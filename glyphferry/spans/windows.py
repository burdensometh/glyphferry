"""Read-only windows of existing bytes and related origin runs."""

from __future__ import annotations

from dataclasses import dataclass

from glyphferry.spans.index import SpanIndex
from glyphferry.spans.model import ByteRange, OutputEvent, SourceEvent, union


@dataclass(frozen=True, slots=True)
class ByteWindow:
    extent: ByteRange
    data: bytes

    def __post_init__(self) -> None:
        if len(self.extent) != len(self.data):
            raise ValueError("window byte length disagrees with its extent")


@dataclass(frozen=True, slots=True)
class ExplainedOutput:
    window: ByteWindow
    events: tuple[OutputEvent, ...]
    inputs: tuple[ByteWindow, ...]
    control: tuple[ByteRange, ...]


@dataclass(frozen=True, slots=True)
class ExplainedSource:
    window: ByteWindow
    events: tuple[SourceEvent, ...]
    outputs: tuple[ByteWindow, ...]
    unmapped: tuple[ByteRange, ...]


class ByteExplorer:
    """Explore frozen physical output and source bytes without rewriting either."""

    def __init__(self, index: SpanIndex, source: bytes, target: bytes) -> None:
        self.index = index
        self.source = source
        self.target = target
        if len(source) != len(index.source.extent) or len(target) != len(index.output.extent):
            raise ValueError("byte buffers do not match event extents")

    @staticmethod
    def _window(data: bytes, extent: ByteRange) -> ByteWindow:
        return ByteWindow(extent, data[extent.start:extent.end])

    def output_at(self, extent: ByteRange) -> ExplainedOutput:
        projection = self.index.from_output(extent)
        related = tuple(self._window(self.source, item) for item in projection.origins)
        return ExplainedOutput(
            self._window(self.target, extent), projection.events, related, projection.control
        )

    def source_at(self, extent: ByteRange) -> ExplainedSource:
        projection = self.index.from_source(extent)
        related = tuple(self._window(self.target, item) for item in projection.outputs)
        return ExplainedSource(
            self._window(self.source, extent), projection.events, related, projection.unmapped
        )

    def output_atoms(self, extent: ByteRange) -> tuple[ByteWindow, ...]:
        """Expand a selection to whole physical output events."""
        projection = self.index.from_output(extent)
        return tuple(self._window(self.target, event.extent) for event in projection.events)

    def shared_output(self, *source_extents: ByteRange) -> tuple[ByteWindow, ...]:
        """Show complete target atoms influenced by every source selection."""
        if not source_extents:
            return ()
        selections = []
        for extent in source_extents:
            selected = {
                child.extent
                for event in self.index.source.overlapping(extent)
                for child in self.index.children(event)
            }
            selections.append(selected)
        common = selections[0].intersection(*selections[1:])
        return tuple(self._window(self.target, extent) for extent in union(common))
