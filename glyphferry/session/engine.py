"""In-process stateful stream transcoding."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Iterable

from glyphferry.decoder import EventDecoder, decoder_for
from glyphferry.encoder.sink import TargetSink
from glyphferry.encoder.writer import TargetEncoder
from glyphferry.input.chunks import InputChunk, SourceCapture
from glyphferry.input.profile import InitialProbe, InputDecision
from glyphferry.normalization.canonical import Normalizer
from glyphferry.normalization.newlines import NewlineFilter
from glyphferry.session.config import MalformedPolicy, SessionConfig
from glyphferry.session.ledger import Counters, Result, RunLedger
from glyphferry.spans.model import ByteRange, Diagnostic, Scalar, SourceEvent, SourceKind


class RunState(str, Enum):
    ACTIVE = "active"
    FINISHED = "finished"
    FAILED = "failed"


class SourceDecodingError(UnicodeError):
    def __init__(self, event: SourceEvent) -> None:
        self.event = event
        super().__init__(
            f"{event.reason} at [{event.extent.start}, {event.extent.end}): {event.raw.hex()}"
        )


@dataclass(frozen=True, slots=True)
class Progress:
    state: RunState
    input_seen: int
    input_classified: int
    output_committed: int
    target_accepted: int
    normalization_pending: int


class Session:
    """One ordered input stream and one ordered target stream.

    A failed feed or close is terminal. The progress object distinguishes complete
    output atoms already recorded by the engine from raw bytes accepted by a sink.
    Input argument errors are raised before changing stream state.
    """

    def __init__(
        self,
        config: SessionConfig = SessionConfig(),
        *,
        sink: TargetSink | None = None,
        keep_bytes: bool = True,
        keep_events: bool = True,
    ) -> None:
        if sink is not None and (sink.position or sink.failed):
            raise ValueError("a fresh session requires a fresh target sink")
        self.config = config
        self.sink = sink
        self.state = RunState.ACTIVE
        self.failure: Exception | None = None
        self.probe = InitialProbe(config.source)
        self.decoder: EventDecoder | None = None
        self.newlines = NewlineFilter(config.newline)
        self.normalizer = Normalizer(config.normalization)
        self.encoder = TargetEncoder(config.target)
        self._capture = SourceCapture(keep_bytes)
        self._ledger = RunLedger(keep_bytes, keep_events)

    @property
    def progress(self) -> Progress:
        ledger = self._ledger
        target_accepted = ledger.output_cursor if self.sink is None else self.sink.position
        return Progress(
            self.state,
            self._capture.size,
            ledger.input_cursor,
            ledger.output_cursor,
            target_accepted,
            self.normalizer.pending_count,
        )

    @property
    def committed_target_sha256(self) -> str:
        return self._ledger.target_hash.hexdigest()

    def _active(self) -> None:
        if self.state is not RunState.ACTIVE:
            raise ValueError(f"session is {self.state.value}")

    def _encode(self, scalars: Iterable[Scalar]) -> None:
        for scalar in scalars:
            self._ledger.commit(self.encoder.push(scalar), self.sink)

    def _normalize(self, scalars: Iterable[Scalar]) -> None:
        for scalar in scalars:
            self._encode(self.normalizer.push(scalar))

    def _event(self, event: SourceEvent) -> None:
        self._ledger.source(event)
        if event.kind is SourceKind.SCALAR:
            self._normalize(self.newlines.push(Scalar(event.text, (event.extent,))))
            return
        if event.kind is not SourceKind.MALFORMED:
            return
        diag = Diagnostic("decode", event.reason, (event.extent,), raw=event.raw)
        self._ledger.diagnosis(diag)
        if self.config.malformed is MalformedPolicy.STRICT:
            raise SourceDecodingError(event)
        if self.config.malformed is MalformedPolicy.REPLACE:
            self._normalize(self.newlines.push(Scalar("\uFFFD", (event.extent,))))
        else:
            self._normalize(self.newlines.boundary())
            self._encode(self.normalizer.boundary())

    def _activate(self, decision: InputDecision) -> None:
        if self.decoder is not None:
            raise AssertionError("input encoding selected twice")
        self.decoder = decoder_for(decision.encoding, decision.consumed)
        if decision.consumed:
            extent = ByteRange(0, decision.consumed)
            self._event(SourceEvent(extent, SourceKind.MARKER, decision.marker))

    def _consume(self, decision: InputDecision | None, payload: bytes) -> None:
        if decision is not None:
            self._activate(decision)
        if payload:
            if self.decoder is None:
                raise AssertionError("input payload without an encoding")
            for event in self.decoder.feed(payload):
                self._event(event)

    def feed(self, data: bytes) -> Progress:
        if not isinstance(data, bytes):
            raise TypeError("session input must be bytes")
        start = self._capture.size
        return self.feed_chunk(InputChunk(ByteRange(start, start + len(data)), data))

    def feed_chunk(self, chunk: InputChunk) -> Progress:
        self._active()
        if not isinstance(chunk, InputChunk):
            raise TypeError("expected InputChunk")
        self._capture.append(chunk)
        try:
            self._consume(*self.probe.feed(chunk.data))
        except Exception as error:
            self.state = RunState.FAILED
            self.failure = error
            raise
        return self.progress

    def finish(self) -> Result:
        self._active()
        try:
            self._consume(*self.probe.finish())
            decoder = self.decoder
            decision = self.probe.decision
            if decoder is None or decision is None:
                raise AssertionError("input encoding unresolved at end of stream")
            for event in decoder.finish():
                self._event(event)
            self._normalize(self.newlines.finish())
            self._encode(self.normalizer.finish())
            self._ledger.commit(self.encoder.finish(), self.sink)
            if self.sink is not None:
                self.sink.flush()
            result = self._final_result(decision)
        except Exception as error:
            self.state = RunState.FAILED
            self.failure = error
            raise
        self.state = RunState.FINISHED
        return result

    def _final_result(self, decision: InputDecision) -> Result:
        ledger = self._ledger
        capture = self._capture
        if ledger.input_cursor != capture.size:
            raise AssertionError("input ledger does not cover the source")
        if ledger.output_cursor != self.encoder.state.position:
            raise AssertionError("output ledger does not cover the target")
        counters = Counters(
            capture.size,
            ledger.output_cursor,
            ledger.source_count,
            ledger.target_count,
            ledger.diagnostic_count,
            self.normalizer.stats,
            self.newlines.stats,
        )
        return Result(
            decision,
            capture.digest,
            ledger.target_hash.hexdigest(),
            counters,
            capture.copy_bytes(),
            None if ledger.target is None else bytes(ledger.target),
            None if ledger.source_events is None else tuple(ledger.source_events),
            None if ledger.output_events is None else tuple(ledger.output_events),
            None if ledger.diagnostics is None else tuple(ledger.diagnostics),
        )


def transcode(chunks: Iterable[bytes], config: SessionConfig = SessionConfig()) -> Result:
    run = Session(config)
    for chunk in chunks:
        run.feed(chunk)
    return run.finish()
