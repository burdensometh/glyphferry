"""Coordinate queries over frozen input and output event partitions."""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from dataclasses import dataclass
from typing import Generic, Iterable, TypeVar

from glyphferry.spans.model import (
    ByteRange,
    OutputEvent,
    OutputKind,
    SourceEvent,
    SourceKind,
    subtract,
    union,
)


Event = TypeVar("Event", SourceEvent, OutputEvent)


class Partition(Generic[Event]):
    """A contiguous ledger with a secondary index over interval ends."""

    def __init__(self, events: Iterable[Event]) -> None:
        self.events = tuple(events)
        ends: list[int] = []
        cursor = 0
        for event in self.events:
            if event.extent.start != cursor:
                raise ValueError(f"noncontiguous event partition at {cursor}")
            cursor = event.extent.end
            ends.append(cursor)
        self._ends = tuple(ends)
        self.extent = ByteRange(0, cursor)

    def overlapping(self, span: ByteRange) -> tuple[Event, ...]:
        if not self.extent.contains(span):
            raise ValueError(f"{span} outside {self.extent}")
        if not span:
            return ()
        first = bisect_right(self._ends, span.start)
        last = bisect_left(self._ends, span.end) + 1
        return self.events[first:last]

    def covering(self, position: int) -> Event:
        if not 0 <= position < self.extent.end:
            raise IndexError(position)
        return self.events[bisect_right(self._ends, position)]

    def boundaries(self, extent: ByteRange) -> tuple[int, ...]:
        """Return complete event ends inside the half-open query."""
        if not self.extent.contains(extent):
            raise ValueError(f"{extent} outside {self.extent}")
        first = bisect_right(self._ends, extent.start)
        last = bisect_right(self._ends, extent.end)
        return self._ends[first:last]

    def is_boundary(self, position: int) -> bool:
        if position == 0:
            return True
        index = bisect_left(self._ends, position)
        return index < len(self._ends) and self._ends[index] == position


@dataclass(frozen=True, slots=True)
class OutputProjection:
    query: ByteRange
    origins: tuple[ByteRange, ...]
    control: tuple[ByteRange, ...]
    events: tuple[OutputEvent, ...]


@dataclass(frozen=True, slots=True)
class SourceProjection:
    query: ByteRange
    outputs: tuple[ByteRange, ...]
    unmapped: tuple[ByteRange, ...]
    events: tuple[SourceEvent, ...]


@dataclass(frozen=True, slots=True)
class _OriginLink:
    span: ByteRange
    event_index: int


class _OriginIndex:
    """Interval links sorted by start, with prefix maxima for overlapping origins."""

    def __init__(self, output: tuple[OutputEvent, ...]) -> None:
        links = [
            _OriginLink(span, index)
            for index, event in enumerate(output)
            for span in event.origins
        ]
        links.sort(key=lambda item: (item.span.start, item.span.end, item.event_index))
        maxima = []
        peak = 0
        for link in links:
            peak = max(peak, link.span.end)
            maxima.append(peak)
        self._links = tuple(links)
        self._starts = tuple(link.span.start for link in self._links)
        self._maxima = tuple(maxima)

    def overlapping(self, span: ByteRange) -> tuple[_OriginLink, ...]:
        if not span:
            return ()
        start = bisect_right(self._maxima, span.start)
        stop = bisect_left(self._starts, span.end)
        return tuple(
            link for link in self._links[start:stop] if link.span.end > span.start
        )


class SpanIndex:
    """Expose the complete contributing events in both coordinate systems.

    A byte in the middle of an encoded scalar still selects that entire scalar.
    Controls and skipped source bytes are reported separately.
    """

    def __init__(
        self,
        source: Iterable[SourceEvent],
        output: Iterable[OutputEvent],
    ) -> None:
        self.source = Partition(source)
        self.output = Partition(output)
        self._validate_origins()
        self._reverse = _OriginIndex(self.output.events)

    def _validate_origins(self) -> None:
        for event in self.output.events:
            for span in event.origins:
                if not self.source.extent.contains(span):
                    raise ValueError(f"output origin outside source extent: {span}")
                if not self.source.is_boundary(span.start) or not self.source.is_boundary(span.end):
                    raise ValueError(f"output origin splits a source event: {span}")
                for parent in self.source.overlapping(span):
                    if parent.kind in (SourceKind.SHIFT, SourceKind.MARKER):
                        raise ValueError("payload origin refers to input control bytes")

    def from_output(self, span: ByteRange) -> OutputProjection:
        events = self.output.overlapping(span)
        origins = union(origin for event in events for origin in event.origins)
        control = union(
            intersection
            for event in events
            if event.kind not in (OutputKind.SCALAR, OutputKind.FALLBACK)
            if (intersection := event.extent.intersection(span)) is not None
        )
        return OutputProjection(span, origins, control, events)

    def from_source(self, span: ByteRange) -> SourceProjection:
        events = self.source.overlapping(span)
        links = self._reverse.overlapping(span)
        matched = {link.event_index for link in links}
        outputs = union(self.output.events[index].extent for index in matched)
        uncovered = subtract(span, (link.span for link in links))
        return SourceProjection(span, outputs, uncovered, events)

    def children(self, event: SourceEvent) -> tuple[OutputEvent, ...]:
        if not event.extent or self.source.covering(event.extent.start) != event:
            raise ValueError("source event does not belong to the index")
        indices = sorted({item.event_index for item in self._reverse.overlapping(event.extent)})
        return tuple(self.output.events[index] for index in indices)

    def parents(self, event: OutputEvent) -> tuple[SourceEvent, ...]:
        if not event.extent or self.output.covering(event.extent.start) != event:
            raise ValueError("output event does not belong to the index")
        return tuple(
            parent for origin in event.origins for parent in self.source.overlapping(origin)
        )
