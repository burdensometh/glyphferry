"""Cross-record queries over the byte coordinates of one batch delivery."""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from typing import Iterable

from glyphferry.spans.index import SpanIndex
from glyphferry.spans.model import ByteRange, subtract, union


@dataclass(frozen=True, slots=True)
class Segment:
    name: str
    source: ByteRange
    target: ByteRange
    index: SpanIndex

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("segment name cannot be empty")
        if len(self.source) != len(self.index.source.extent):
            raise ValueError("segment source length differs from its trace")
        if len(self.target) != len(self.index.output.extent):
            raise ValueError("segment target length differs from its trace")


@dataclass(frozen=True, slots=True)
class SegmentProjection:
    segment: str
    queried: ByteRange
    related: tuple[ByteRange, ...]
    unlinked: tuple[ByteRange, ...]


@dataclass(frozen=True, slots=True)
class BatchProjection:
    extent: ByteRange
    parts: tuple[SegmentProjection, ...]
    uncovered: tuple[ByteRange, ...]


class BatchIndex:
    """Interpret failed source records as gaps and target control as unlinked bytes."""

    def __init__(
        self,
        segments: Iterable[Segment],
        source_length: int,
        target_length: int,
    ) -> None:
        self.segments = tuple(segments)
        self.source = ByteRange(0, source_length)
        self.target = ByteRange(0, target_length)
        names = set()
        source_cursor = 0
        output_cursor = 0
        for entry in self.segments:
            if entry.name in names:
                raise ValueError("duplicate segment")
            if entry.source.start < source_cursor or not self.source.contains(entry.source):
                raise ValueError("segment source range out of sequence")
            if entry.target.start != output_cursor or not self.target.contains(entry.target):
                raise ValueError("segment target range out of sequence")
            source_cursor = entry.source.end
            output_cursor = entry.target.end
            names.add(entry.name)
        if output_cursor != target_length:
            raise ValueError("segments do not cover delivery")
        self._source_end = tuple(item.source.end for item in self.segments)
        self._target_end = tuple(item.target.end for item in self.segments)

    def from_source(self, span: ByteRange) -> BatchProjection:
        if not self.source.contains(span):
            raise ValueError("query outside batch source")
        if not span:
            return BatchProjection(span, (), ())
        parts = []
        for entry in self.segments[bisect_right(self._source_end, span.start):]:
            if entry.source.start >= span.end:
                break
            intersection = entry.source.intersection(span)
            if intersection is None:
                continue
            local = entry.index.from_source(intersection.shift(-entry.source.start))
            parts.append(SegmentProjection(
                entry.name,
                intersection,
                union(item.shift(entry.target.start) for item in local.outputs),
                union(item.shift(entry.source.start) for item in local.unmapped),
            ))
        return BatchProjection(span, tuple(parts), subtract(span, (part.queried for part in parts)))

    def from_target(self, span: ByteRange) -> BatchProjection:
        if not self.target.contains(span):
            raise ValueError("query outside batch delivery")
        if not span:
            return BatchProjection(span, (), ())
        parts = []
        for entry in self.segments[bisect_right(self._target_end, span.start):]:
            if entry.target.start >= span.end:
                break
            intersection = entry.target.intersection(span)
            if intersection is None:
                continue
            local = entry.index.from_output(intersection.shift(-entry.target.start))
            parts.append(SegmentProjection(
                entry.name,
                intersection,
                union(item.shift(entry.source.start) for item in local.origins),
                union(item.shift(entry.target.start) for item in local.control),
            ))
        return BatchProjection(span, tuple(parts), ())
