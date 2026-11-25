"""Resolve logical log line coordinates against frozen target bytes."""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from typing import Iterable

from glyphferry.spans.index import OutputProjection, SpanIndex
from glyphferry.spans.model import ByteRange, OutputEvent


@dataclass(frozen=True, slots=True)
class TargetLine:
    number: int
    content: ByteRange
    ending: ByteRange
    columns: tuple[ByteRange, ...]

    @property
    def extent(self) -> ByteRange:
        return ByteRange(self.content.start, self.ending.end)

    def column(self, number: int) -> ByteRange:
        if type(number) is not int or not 1 <= number <= len(self.columns):
            raise IndexError(number)
        return self.columns[number - 1]


@dataclass(frozen=True, slots=True)
class LinePosition:
    line: int
    column: int | None
    atom: ByteRange
    is_ending: bool


class _LineBuilder:
    def __init__(self) -> None:
        self.lines: list[TargetLine] = []
        self.start = 0
        self.end = 0
        self.pending: OutputEvent | None = None
        self.columns: list[ByteRange] = []

    def _close(self, ending: ByteRange) -> None:
        content = ByteRange(self.start, ending.start)
        self.lines.append(TargetLine(len(self.lines) + 1, content, ending, tuple(self.columns)))
        self.columns.clear()
        self.start = ending.end

    def append(self, event: OutputEvent) -> None:
        if event.extent.start != self.end:
            raise ValueError("line index needs contiguous output events")
        self.end = event.extent.end
        previous = self.pending
        self.pending = None
        if previous is not None and event.rendered == "\n":
            self._close(ByteRange(previous.extent.start, event.extent.end))
            return
        if previous is not None:
            self._close(previous.extent)
        if event.rendered == "\r":
            self.pending = event
        elif event.rendered == "\n":
            self._close(event.extent)
        elif event.rendered:
            self.columns.append(event.extent)

    def finish(self) -> tuple[TargetLine, ...]:
        if self.pending is not None:
            self._close(self.pending.extent)
            self.pending = None
        self._close(ByteRange(self.end, self.end))
        return tuple(self.lines)


class LineIndex:
    """Treat LF, CR and adjacent CR/LF atom pairs as line terminators."""

    def __init__(self, events: Iterable[OutputEvent]) -> None:
        builder = _LineBuilder()
        self._events = tuple(events)
        for event in self._events:
            builder.append(event)
        self.lines = builder.finish()
        self.extent = ByteRange(0, builder.end)
        self._line_ends = tuple(line.extent.end for line in self.lines)
        self._event_ends = tuple(event.extent.end for event in self._events)
        self._column_starts = tuple(
            tuple(item.start for item in line.columns) for line in self.lines
        )

    def line(self, number: int) -> TargetLine:
        if type(number) is not int or not 1 <= number <= len(self.lines):
            raise IndexError(number)
        return self.lines[number - 1]

    def locate(self, offset: int) -> LinePosition:
        if type(offset) is not int or not 0 <= offset < self.extent.end:
            raise IndexError(offset)
        index = bisect_right(self._line_ends, offset)
        line = self.lines[index]
        event = self._events[bisect_right(self._event_ends, offset)]
        if line.ending.start <= offset:
            return LinePosition(line.number, None, event.extent, True)
        if not event.rendered:
            return LinePosition(line.number, None, event.extent, False)
        column = bisect_right(self._column_starts[index], offset)
        if not column or line.columns[column - 1] != event.extent:
            raise AssertionError("line scalar is not present in its column index")
        return LinePosition(line.number, column, event.extent, False)

    def from_columns(
        self, spans: SpanIndex, number: int, first: int, last: int,
    ) -> OutputProjection:
        """Project a closed range of columns including intervening physical controls."""
        line = self.line(number)
        start = line.column(first)
        stop = line.column(last)
        if last < first:
            raise ValueError("column endpoints must be ordered")
        if spans.output.events != self._events:
            raise ValueError("line and source indexes refer to different output")
        return spans.from_output(ByteRange(start.start, stop.end))
