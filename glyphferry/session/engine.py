"""In-process stateful stream transcoding."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Iterable

from glyphferry.decoder import EventDecoder, decoder_for
from glyphferry.decoder.shiftlog import ShiftLogDecoder, ShiftPlane
from glyphferry.encoder.sink import TargetSink
from glyphferry.encoder.writer import TargetEncoder, TargetState
from glyphferry.input.chunks import InputChunk, SourceCapture
from glyphferry.input.profile import Encoding, InitialProbe, InputDecision
from glyphferry.normalization.canonical import Normalizer, NormalizerState
from glyphferry.normalization.newlines import NewlineFilter, NewlineState
from glyphferry.session.config import MalformedPolicy, SessionConfig
from glyphferry.session.hashstate import PortableSha256, Sha256State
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


@dataclass(frozen=True, slots=True)
class SessionState:
    """Everything needed to rebuild an active session without its history.

    Coordinates stay absolute: the decoder, ledger and encoder resume at the
    original stream positions, so later events keep their physical extents.
    """

    capture_size: int
    capture_hash: Sha256State
    ledger_input: int
    ledger_output: int
    target_hash: Sha256State
    probe_pending: bytes
    decision: InputDecision | None
    decoder_pending: bytes
    decoder_plane: ShiftPlane
    newline: NewlineState
    normalizer: NormalizerState
    encoder: TargetState
    source_events: int
    output_events: int
    diagnostics: int

    def __post_init__(self) -> None:
        numeric = (
            self.capture_size, self.ledger_input, self.ledger_output,
            self.source_events, self.output_events, self.diagnostics,
        )
        if any(type(value) is not int or value < 0 for value in numeric):
            raise ValueError("session state coordinates must be nonnegative integers")
        if not isinstance(self.capture_hash, Sha256State) or not isinstance(
            self.target_hash, Sha256State
        ):
            raise TypeError("session state requires portable hash states")
        if self.capture_hash.length != self.capture_size:
            raise ValueError("source hash does not cover the captured input")
        if self.target_hash.length != self.ledger_output:
            raise ValueError("target hash does not cover the committed output")
        if not isinstance(self.probe_pending, bytes) or not isinstance(
            self.decoder_pending, bytes
        ):
            raise TypeError("pending input must be bytes")
        if self.decision is not None and not isinstance(self.decision, InputDecision):
            raise TypeError("session state decision is invalid")
        if not isinstance(self.decoder_plane, ShiftPlane):
            raise TypeError("session state decoder plane is invalid")
        if not isinstance(self.newline, NewlineState):
            raise TypeError("session state newline is invalid")
        if not isinstance(self.normalizer, NormalizerState):
            raise TypeError("session state normalizer is invalid")
        if not isinstance(self.encoder, TargetState):
            raise TypeError("session state encoder is invalid")
        if self.encoder.closed:
            raise ValueError("a finished session cannot be restored")
        if self.encoder.position != self.ledger_output:
            raise ValueError("encoder position disagrees with committed output")
        if not self.encoder.opened and self.ledger_output:
            raise ValueError("committed output requires an opened encoder")
        pending = self.probe_pending + self.decoder_pending
        if self.capture_size != self.ledger_input + len(pending):
            raise ValueError("pending bytes do not cover the captured input")
        if self.decision is None:
            if self.ledger_input or self.decoder_pending:
                raise ValueError("classified input before an encoding decision")
        elif self.probe_pending:
            raise ValueError("decided probe cannot retain undecided bytes")
        if self.decision is None or self.decision.encoding is not Encoding.SHIFTLOG:
            if self.decoder_plane is not ShiftPlane.ASCII:
                raise ValueError("only a shiftlog decoder carries a plane")
        held = [self.newline.pending, *self.normalizer.atoms]
        if any(
            origin.end > self.ledger_input
            for scalar in held if scalar is not None for origin in scalar.origins
        ):
            raise ValueError("pending scalars reach beyond the classified input")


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

    @classmethod
    def portable(
        cls,
        config: SessionConfig = SessionConfig(),
        *,
        sink: TargetSink | None = None,
    ) -> "Session":
        """A handoff-capable session: no byte retention, portable hashing.

        The pure-Python digest is slower than hashlib, so only sessions meant
        for snapshot() pay for it. Events and bytes are not retained.
        """
        session = cls(config, sink=sink, keep_bytes=False, keep_events=False)
        session._capture = SourceCapture(False, PortableSha256())
        session._ledger = RunLedger(False, False, PortableSha256())
        return session

    @classmethod
    def restore(
        cls,
        config: SessionConfig,
        state: SessionState,
        *,
        sink: TargetSink | None = None,
    ) -> "Session":
        """Rebuild an active session from a snapshot in another process."""
        if not isinstance(config, SessionConfig):
            raise TypeError("expected a SessionConfig")
        if not isinstance(state, SessionState):
            raise TypeError("expected a SessionState")
        if sink is not None and (sink.failed or sink.position != state.ledger_output):
            raise ValueError("restore sink must sit at the committed target position")
        session = cls(config, keep_bytes=False, keep_events=False)
        session.probe.pending = state.probe_pending
        session.probe.decision = state.decision
        if state.decision is not None:
            decoder = decoder_for(state.decision.encoding, state.ledger_input)
            decoder.pending = state.decoder_pending
            if isinstance(decoder, ShiftLogDecoder):
                decoder.plane = state.decoder_plane
            session.decoder = decoder
        session.newlines = NewlineFilter.restore(config.newline, state.newline)
        session.normalizer = Normalizer.restore(config.normalization, state.normalizer)
        session.encoder = TargetEncoder.restore(config.target, state.encoder)
        session._capture = SourceCapture.resumed(
            state.capture_size, PortableSha256(state.capture_hash)
        )
        ledger = RunLedger(False, False, PortableSha256(state.target_hash))
        ledger.input_cursor = state.ledger_input
        ledger.output_cursor = state.ledger_output
        ledger.source_count = state.source_events
        ledger.target_count = state.output_events
        ledger.diagnostic_count = state.diagnostics
        session._ledger = ledger
        session.sink = sink
        return session

    def snapshot(self) -> SessionState:
        """Capture the pending state of an active, portably hashed session."""
        if self.state is not RunState.ACTIVE:
            raise ValueError("only an active session can be snapshot")
        capture_hasher = self._capture.hasher
        target_hasher = self._ledger.target_hash
        if not isinstance(capture_hasher, PortableSha256) or not isinstance(
            target_hasher, PortableSha256
        ):
            raise ValueError("session hashing is not portable")
        decoder = self.decoder
        decoder_pending = b"" if decoder is None else decoder.pending
        plane = decoder.plane if isinstance(decoder, ShiftLogDecoder) else ShiftPlane.ASCII
        ledger = self._ledger
        return SessionState(
            self._capture.size,
            capture_hasher.snapshot(),
            ledger.input_cursor,
            ledger.output_cursor,
            target_hasher.snapshot(),
            self.probe.pending,
            self.probe.decision,
            decoder_pending,
            plane,
            self.newlines.snapshot(),
            self.normalizer.snapshot(),
            self.encoder.state,
            ledger.source_count,
            ledger.target_count,
            ledger.diagnostic_count,
        )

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
