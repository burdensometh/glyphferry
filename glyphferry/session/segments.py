"""Segmented log-stream transcoding over the binary segment wire.

The wire carries consecutive segments, each with an explicit encoding code,
a big-endian length and a payload (see :mod:`glyphferry.input.segments`).
A :class:`SegmentSession` feeds arbitrary caller chunks through the chunk
incremental framer and runs one continuous target pipeline:

* segment headers are recorded as source control bytes at their original
  stream coordinates but never become character input;
* each segment gets a fresh decoder positioned at its payload's absolute
  offset, so a truncated trailing character, a ShiftLog plane or an
  unclosed normalization unit is handled inside the segment and never
  leaks into the next one;
* newline and normalization state are fenced at every segment boundary,
  while the target encoder and output ledger stay continuous, so all
  segment outputs form one ordered target stream with global coordinates;
* every source event, diagnostic and output origin uses coordinates in the
  original framed byte stream, and a single :class:`~glyphferry.spans.index.SpanIndex`
  answers both query directions.

An unknown encoding code or a truncated frame is a structural rejection:
by default the session fails with :class:`SegmentFramingError`; with
``continue_on_error=True`` the segment is recorded as rejected (never
published) and conversion continues with the following segment.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from enum import Enum
from typing import BinaryIO, Callable, Iterable

from glyphferry.decoder import decoder_for
from glyphferry.encoder.sink import TargetSink
from glyphferry.encoder.writer import TargetEncoder
from glyphferry.input.chunks import InputChunk, SourceCapture, read_chunks
from glyphferry.input.profile import Encoding, InputDecision, InitialProbe
from glyphferry.input.segments import (
    SEGMENT_ENCODINGS,
    SegmentFramer,
    SegmentFrame,
    TruncatedSegment,
)
from glyphferry.normalization.canonical import Normalizer
from glyphferry.normalization.newlines import NewlineFilter
from glyphferry.session.config import MalformedPolicy, SessionConfig
from glyphferry.session.engine import Progress, RunState, SourceDecodingError
from glyphferry.session.ledger import Counters, RunLedger
from glyphferry.session.stream import StreamFailure, StreamOptions
from glyphferry.spans.index import SpanIndex
from glyphferry.spans.model import (
    ByteRange,
    Diagnostic,
    OutputEvent,
    Scalar,
    SourceEvent,
    SourceKind,
)
from glyphferry.spans.windows import ByteExplorer


class SegmentPublication(str, Enum):
    """Publication state of one framed segment."""

    PUBLISHED = "published"
    REJECTED = "rejected"


class SegmentFramingError(ValueError):
    """A segment violates the wire contract: unknown code or truncation."""

    def __init__(
        self,
        reason: str,
        extent: ByteRange,
        *,
        code: int | None = None,
    ) -> None:
        self.reason = reason
        self.extent = extent
        self.code = code
        super().__init__(
            f"segment framing {reason} at [{extent.start}, {extent.end})"
            + (f" (code {code})" if code is not None else "")
        )


# Descriptive aliases for callers that prefer protocol-oriented naming.
SegmentProtocolError = SegmentFramingError
SegmentFormatError = SegmentFramingError


@dataclass(frozen=True, slots=True)
class SegmentOutcome:
    """Per-segment publication receipt with coordinates in the original stream."""

    index: int
    code: int | None
    encoding: Encoding | None
    complete: bool
    frame: ByteRange
    header: ByteRange
    payload: ByteRange
    target: ByteRange
    status: SegmentPublication
    reason: str = ""

    @property
    def published(self) -> bool:
        return self.status is SegmentPublication.PUBLISHED


@dataclass(frozen=True, slots=True)
class SegmentResult:
    """Complete conversion of a framed stream with global-coordinate evidence."""

    config: SessionConfig
    source_sha256: str
    target_sha256: str
    counters: Counters
    source: bytes | None
    target: bytes | None
    source_events: tuple[SourceEvent, ...] | None
    output_events: tuple[OutputEvent, ...] | None
    diagnostics: tuple[Diagnostic, ...] | None
    segments: tuple[SegmentOutcome, ...]
    decisions: tuple[InputDecision, ...] = ()

    def trace(self) -> SpanIndex:
        """Bidirectional index over the whole original stream and target."""
        if self.source_events is None or self.output_events is None:
            raise ValueError("event capture was disabled")
        return SpanIndex(self.source_events, self.output_events)

    def explorer(self) -> ByteExplorer:
        if self.source is None or self.target is None:
            raise ValueError("byte capture was disabled")
        return ByteExplorer(self.trace(), self.source, self.target)

    def segment(self, index: int) -> SegmentOutcome:
        for outcome in self.segments:
            if outcome.index == index:
                return outcome
        raise KeyError(index)

    @property
    def published_segments(self) -> tuple[SegmentOutcome, ...]:
        return tuple(item for item in self.segments if item.published)

    @property
    def rejected_segments(self) -> tuple[SegmentOutcome, ...]:
        return tuple(item for item in self.segments if not item.published)


class SegmentSession:
    """Stateful segmented transcoder; one original stream, one target stream.

    A failed feed or close is terminal. Coordinates throughout are offsets in
    the caller's original framed bytes, independent of how chunks were cut.
    """

    def __init__(
        self,
        config: SessionConfig = SessionConfig(),
        *,
        sink: TargetSink | None = None,
        keep_bytes: bool = True,
        keep_events: bool = True,
        continue_on_error: bool = False,
    ) -> None:
        if sink is not None and (sink.position or sink.failed):
            raise ValueError("a fresh segment session requires a fresh target sink")
        if not isinstance(config, SessionConfig):
            raise TypeError("config must be a SessionConfig")
        if type(continue_on_error) is not bool:
            raise TypeError("continue_on_error must be a bool")
        self.config = config
        self.sink = sink
        self.continue_on_error = continue_on_error
        self.state = RunState.ACTIVE
        self.failure: Exception | None = None
        self.framer = SegmentFramer()
        self.newlines = NewlineFilter(config.newline)
        self.normalizer = Normalizer(config.normalization)
        self.encoder = TargetEncoder(config.target)
        self._capture = SourceCapture(keep_bytes)
        self._ledger = RunLedger(keep_bytes, keep_events)
        self._outcomes: list[SegmentOutcome] = []
        self._decisions: list[InputDecision] = []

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

    def _active(self) -> None:
        if self.state is not RunState.ACTIVE:
            raise ValueError(f"segment session is {self.state.value}")

    # -- stage plumbing -------------------------------------------------

    def _encode_scalar(self, scalar: Scalar) -> None:
        self._ledger.commit(self.encoder.push(scalar), self.sink)

    def _normalize_scalar(self, scalar: Scalar) -> None:
        for emitted in self.normalizer.push(scalar):
            self._encode_scalar(emitted)

    def _push_newline(self, scalar: Scalar) -> None:
        for rendered in self.newlines.push(scalar):
            self._normalize_scalar(rendered)

    def _flush_newline_boundary(self) -> None:
        """Release a CR pending across caller cuts at a segment fence."""
        for scalar in self.newlines.boundary():
            self._normalize_scalar(scalar)

    def _flush_normalizer_boundary(self) -> None:
        """Flush the normalization unit so marks cannot cross segments."""
        for scalar in self.normalizer.boundary():
            self._encode_scalar(scalar)

    def _handle_source_event(self, event: SourceEvent) -> None:
        self._ledger.source(event)
        if event.kind is SourceKind.SCALAR:
            self._push_newline(Scalar(event.text, (event.extent,)))
            return
        if event.kind is not SourceKind.MALFORMED:
            # MARKER (segment header or payload BOM) and SHIFT events are
            # recorded provenance but never enter the character pipeline.
            return
        diagnostic = Diagnostic("decode", event.reason, (event.extent,), raw=event.raw)
        self._ledger.diagnosis(diagnostic)
        if self.config.malformed is MalformedPolicy.STRICT:
            raise SourceDecodingError(event)
        if self.config.malformed is MalformedPolicy.REPLACE:
            self._push_newline(Scalar("\uFFFD", (event.extent,)))
        else:  # SKIP: open a newline and normalization boundary at the gap
            self._flush_newline_boundary()
            self._flush_normalizer_boundary()

    # -- ingress --------------------------------------------------------

    def feed(self, data: bytes) -> Progress:
        if not isinstance(data, bytes):
            raise TypeError("segment session input must be bytes")
        start = self._capture.size
        return self.feed_chunk(InputChunk(ByteRange(start, start + len(data)), data))

    def feed_chunk(self, chunk: InputChunk) -> Progress:
        self._active()
        if not isinstance(chunk, InputChunk):
            raise TypeError("expected InputChunk")
        self._capture.append(chunk)
        try:
            for frame in self.framer.feed(chunk.data):
                self._process_frame(frame)
        except Exception as error:
            self.state = RunState.FAILED
            self.failure = error
            raise
        return self.progress

    def _payload_with_marker(self, frame: SegmentFrame) -> tuple[int, SourceEvent | None, bytes]:
        """Apply the configured marker policy to an explicitly coded segment.

        Returns the decoder start coordinate (absolute), an optional marker
        source event covering a fully recognized leading marker, and the
        payload bytes the decoder should walk.
        """
        source_profile = self.config.source
        profile = replace(
            source_profile,
            encoding=frame.encoding,
            marker=source_profile.marker,
        )
        probe = InitialProbe(profile)
        decision, released = probe.feed(frame.payload)
        if decision is None:
            decision, released = probe.finish()
        marker_event: SourceEvent | None = None
        decoder_start = frame.payload_range.start
        if decision.consumed:
            marker_extent = ByteRange(
                frame.payload_range.start,
                frame.payload_range.start + decision.consumed,
            )
            marker_event = SourceEvent(
                marker_extent, SourceKind.MARKER, decision.marker
            )
            decoder_start = marker_extent.end
        self._decisions.append(decision)
        return decoder_start, marker_event, released

    def _reject_invalid_code(self, frame: SegmentFrame) -> SegmentOutcome:
        diagnostic = Diagnostic(
            "decode",
            "segment-invalid-code",
            (frame.code_range,),
            raw=frame.header,
        )
        self._ledger.diagnosis(diagnostic)
        # The declared payload still belongs to the original stream partition;
        # record it as undecodable bytes rather than silently dropping them.
        if frame.payload:
            self._ledger.source(SourceEvent(
                frame.payload_range,
                SourceKind.MALFORMED,
                frame.payload,
                reason="segment-invalid-code",
            ))
        return SegmentOutcome(
            index=frame.index,
            code=frame.code,
            encoding=None,
            complete=True,
            frame=frame.frame_range,
            header=frame.header_range,
            payload=frame.payload_range,
            target=ByteRange(self._ledger.output_cursor, self._ledger.output_cursor),
            status=SegmentPublication.REJECTED,
            reason="segment-invalid-code",
        )

    def _process_frame(self, frame: SegmentFrame) -> None:
        target_start = self._ledger.output_cursor
        # The framing header is source evidence with original coordinates,
        # but it is never decoded into the character stream.
        self._ledger.source(SourceEvent(
            frame.header_range, SourceKind.MARKER, frame.header
        ))

        if frame.encoding is None:
            outcome = self._reject_invalid_code(frame)
            self._outcomes.append(outcome)
            if not self.continue_on_error:
                raise SegmentFramingError(
                    "segment-invalid-code", frame.code_range, code=frame.code
                )
            return

        decoder_start, marker_event, payload = self._payload_with_marker(frame)
        if marker_event is not None:
            self._ledger.source(marker_event)

        decoder = decoder_for(frame.encoding, decoder_start)
        for event in decoder.feed(payload):
            self._handle_source_event(event)
        # Finalize inside the segment: a trailing incomplete scalar/escape or
        # odd UTF-16 byte is reported here and never awaiting the next frame.
        for event in decoder.finish():
            self._handle_source_event(event)

        # Segment-local fences for newline pairing and normalization state.
        self._flush_newline_boundary()
        self._flush_normalizer_boundary()

        self._outcomes.append(SegmentOutcome(
            index=frame.index,
            code=frame.code,
            encoding=frame.encoding,
            complete=True,
            frame=frame.frame_range,
            header=frame.header_range,
            payload=frame.payload_range,
            target=ByteRange(target_start, self._ledger.output_cursor),
            status=SegmentPublication.PUBLISHED,
        ))

    def _record_truncation(self, truncated: TruncatedSegment) -> SegmentOutcome:
        extent = truncated.extent
        self._ledger.source(SourceEvent(
            extent, SourceKind.MALFORMED, truncated.data, reason=truncated.reason
        ))
        self._ledger.diagnosis(Diagnostic(
            "decode", truncated.reason, (extent,), raw=truncated.data
        ))
        encoding = (
            SEGMENT_ENCODINGS.get(truncated.code)
            if truncated.code is not None else None
        )
        outcome = SegmentOutcome(
            index=len(self._outcomes),
            code=truncated.code,
            encoding=encoding,
            complete=False,
            frame=extent,
            header=truncated.header_extent,
            payload=truncated.payload_extent,
            target=ByteRange(self._ledger.output_cursor, self._ledger.output_cursor),
            status=SegmentPublication.REJECTED,
            reason=truncated.reason,
        )
        self._outcomes.append(outcome)
        return outcome

    # -- completion -----------------------------------------------------

    def finish(self) -> SegmentResult:
        self._active()
        try:
            truncated = self.framer.finish()
            if truncated is not None:
                self._record_truncation(truncated)
                if not self.continue_on_error:
                    raise SegmentFramingError(
                        truncated.reason,
                        truncated.extent,
                        code=truncated.code,
                    )
            # Close the one continuous target pipeline exactly once.
            for scalar in self.newlines.finish():
                self._normalize_scalar(scalar)
            for scalar in self.normalizer.finish():
                self._encode_scalar(scalar)
            self._ledger.commit(self.encoder.finish(), self.sink)
            if self.sink is not None:
                self.sink.flush()
            result = self._final_result()
        except Exception as error:
            self.state = RunState.FAILED
            self.failure = error
            raise
        self.state = RunState.FINISHED
        return result

    def _final_result(self) -> SegmentResult:
        ledger = self._ledger
        capture = self._capture
        if ledger.input_cursor != capture.size:
            raise AssertionError("segment ledger does not cover the original stream")
        if ledger.output_cursor != self.encoder.state.position:
            raise AssertionError("segment output ledger does not cover the target")
        counters = Counters(
            capture.size,
            ledger.output_cursor,
            ledger.source_count,
            ledger.target_count,
            ledger.diagnostic_count,
            self.normalizer.stats,
            self.newlines.stats,
        )
        return SegmentResult(
            config=self.config,
            source_sha256=capture.digest,
            target_sha256=ledger.target_hash.hexdigest(),
            counters=counters,
            source=capture.copy_bytes(),
            target=None if ledger.target is None else bytes(ledger.target),
            source_events=(
                None if ledger.source_events is None else tuple(ledger.source_events)
            ),
            output_events=(
                None if ledger.output_events is None else tuple(ledger.output_events)
            ),
            diagnostics=(
                None if ledger.diagnostics is None else tuple(ledger.diagnostics)
            ),
            segments=tuple(self._outcomes),
            decisions=tuple(self._decisions),
        )


def _as_chunk_iterable(chunks: Iterable[bytes] | bytes) -> Iterable[bytes]:
    if isinstance(chunks, (bytes, bytearray, memoryview)):
        return (bytes(chunks),)
    return chunks


def transcode_segments(
    chunks: Iterable[bytes] | bytes,
    config: SessionConfig = SessionConfig(),
    *,
    continue_on_error: bool = False,
    keep_bytes: bool = True,
    keep_events: bool = True,
) -> SegmentResult:
    """Transcode a stream of binary segments from arbitrary byte chunks.

    The same framed bytes produce the same :class:`SegmentResult` for every
    chunking. Structural segment faults raise :class:`SegmentFramingError`
    unless ``continue_on_error`` is set, in which case rejected segments are
    reported in ``result.segments`` and omitted from the continuous target.
    """
    run = SegmentSession(
        config,
        continue_on_error=continue_on_error,
        keep_bytes=keep_bytes,
        keep_events=keep_events,
    )
    for chunk in _as_chunk_iterable(chunks):
        if isinstance(chunk, InputChunk):
            run.feed_chunk(chunk)
        else:
            run.feed(chunk)
    return run.finish()


def transcode_segment_stream(
    source: BinaryIO,
    target: BinaryIO,
    config: SessionConfig = SessionConfig(),
    options: StreamOptions = StreamOptions(),
    *,
    observe: Callable[[Progress], None] | None = None,
    continue_on_error: bool = False,
) -> SegmentResult:
    """Convert segment frames from a blocking binary handle to a target handle.

    The caller owns both handles; coordinate and failure semantics match
    :func:`glyphferry.session.stream.transcode_stream`, with
    :class:`StreamFailure` carrying the last committed progress.
    """
    sink = TargetSink(target)
    run = SegmentSession(
        config,
        sink=sink,
        keep_bytes=options.keep_bytes,
        keep_events=options.keep_events,
        continue_on_error=continue_on_error,
    )
    try:
        for chunk in read_chunks(
            source,
            block_size=options.block_size,
            exact_length=options.exact_input_bytes,
        ):
            progress = run.feed_chunk(chunk)
            if observe is not None:
                observe(progress)
        result = run.finish()
        if observe is not None:
            observe(run.progress)
        return result
    except Exception as error:
        raise StreamFailure(run.progress, error) from error


# Convenience aliases for callers using verb-first or feature-first naming.
transcode_segment = transcode_segments
transcode_segmented = transcode_segments
