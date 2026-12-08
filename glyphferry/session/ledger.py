"""Record committed output and retain enough bytes for independent review."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256

from glyphferry.encoder.sink import TargetSink
from glyphferry.encoder.writer import Encoded
from glyphferry.input.profile import InputDecision
from glyphferry.normalization.canonical import NormalizationStats
from glyphferry.normalization.newlines import NewlineStats
from glyphferry.spans.index import SpanIndex
from glyphferry.spans.model import Diagnostic, OutputEvent, SourceEvent
from glyphferry.spans.windows import ByteExplorer


@dataclass(frozen=True, slots=True)
class Counters:
    input_bytes: int
    emitted_bytes: int
    source_events: int
    output_events: int
    diagnostics: int
    normalization: NormalizationStats
    newlines: NewlineStats


@dataclass(frozen=True, slots=True)
class Result:
    decision: InputDecision
    source_sha256: str
    target_sha256: str
    counters: Counters
    source: bytes | None
    target: bytes | None
    source_events: tuple[SourceEvent, ...] | None
    output_events: tuple[OutputEvent, ...] | None
    diagnostics: tuple[Diagnostic, ...] | None

    def trace(self) -> SpanIndex:
        if self.source_events is None or self.output_events is None:
            raise ValueError("event capture was disabled")
        return SpanIndex(self.source_events, self.output_events)

    def explorer(self) -> ByteExplorer:
        if self.source is None or self.target is None:
            raise ValueError("byte capture was disabled")
        return ByteExplorer(self.trace(), self.source, self.target)


class RunLedger:
    def __init__(self, keep_bytes: bool, keep_events: bool, hasher=None) -> None:
        self.source_events: list[SourceEvent] | None = [] if keep_events else None
        self.output_events: list[OutputEvent] | None = [] if keep_events else None
        self.diagnostics: list[Diagnostic] | None = [] if keep_events else None
        self.target: bytearray | None = bytearray() if keep_bytes else None
        self.target_hash = sha256() if hasher is None else hasher
        self.source_count = 0
        self.target_count = 0
        self.diagnostic_count = 0
        self.input_cursor = 0
        self.output_cursor = 0

    def source(self, event: SourceEvent) -> None:
        if event.extent.start != self.input_cursor:
            raise ValueError("source event has a discontinuous extent")
        self.input_cursor = event.extent.end
        self.source_count += 1
        if self.source_events is not None:
            self.source_events.append(event)

    def diagnosis(self, item: Diagnostic) -> None:
        self.diagnostic_count += 1
        if self.diagnostics is not None:
            self.diagnostics.append(item)

    def commit(self, encoded: Encoded, sink: TargetSink | None) -> None:
        cursor = self.output_cursor
        for event in encoded.events:
            if event.extent.start != cursor:
                raise ValueError("output event has a discontinuous extent")
            cursor = event.extent.end
        data = encoded.data
        if data and sink is not None:
            if sink.position != self.output_cursor:
                raise OSError("target sink position has moved")
            sink.write(data)
        self.output_cursor = cursor
        self.target_hash.update(data)
        if self.target is not None:
            self.target.extend(data)
        self.target_count += len(encoded.events)
        if self.output_events is not None:
            self.output_events.extend(encoded.events)
        if encoded.diagnostic is not None:
            self.diagnosis(encoded.diagnostic)
