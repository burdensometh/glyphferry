"""Join externally supplied source regions with frozen conversion evidence."""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from dataclasses import dataclass
from typing import Iterable

from glyphferry.spans.index import SpanIndex
from glyphferry.spans.model import ByteRange, union


@dataclass(frozen=True, slots=True)
class Annotation:
    label: str
    source: ByteRange

    def __post_init__(self) -> None:
        if not isinstance(self.label, str) or not self.label.strip():
            raise ValueError("annotation label must be nonempty")
        if not isinstance(self.source, ByteRange) or not self.source:
            raise ValueError("annotation must cover source bytes")


@dataclass(frozen=True, slots=True)
class AnnotatedOutput:
    annotation: Annotation
    target: tuple[ByteRange, ...]
    unlinked_source: tuple[ByteRange, ...]


@dataclass(frozen=True, slots=True)
class OutputAnnotations:
    query: ByteRange
    labels: tuple[Annotation, ...]
    unannotated: tuple[ByteRange, ...]
    control: tuple[ByteRange, ...]


class AnnotationIndex:
    """Permit overlapping external annotations and exact preservation of source holes."""

    def __init__(self, spans: SpanIndex, annotations: Iterable[Annotation]) -> None:
        values = tuple(annotations)
        if len(values) != len(set(values)):
            raise ValueError("duplicate source annotation")
        if any(not spans.source.extent.contains(item.source) for item in values):
            raise ValueError("annotation lies outside source coordinates")
        self.spans = spans
        self.items = tuple(sorted(
            values, key=lambda value: (value.source.start, value.source.end, value.label)
        ))
        self._starts = tuple(item.source.start for item in self.items)
        maxima = []
        maximum = 0
        for annotation in self.items:
            maximum = max(maximum, annotation.source.end)
            maxima.append(maximum)
        self._maxima = tuple(maxima)

    def overlapping(self, source: ByteRange) -> tuple[Annotation, ...]:
        if not self.spans.source.extent.contains(source):
            raise ValueError("annotation query outside source range")
        if not source:
            return ()
        first = bisect_right(self._maxima, source.start)
        stop = bisect_left(self._starts, source.end)
        return tuple(item for item in self.items[first:stop] if item.source.overlaps(source))

    def project(self, annotation: Annotation) -> AnnotatedOutput:
        if annotation not in self.overlapping(annotation.source):
            raise ValueError("annotation does not belong to the index")
        result = self.spans.from_source(annotation.source)
        return AnnotatedOutput(annotation, result.outputs, result.unmapped)

    def on_output(self, target: ByteRange) -> OutputAnnotations:
        from glyphferry.spans.model import subtract

        relation = self.spans.from_output(target)
        found = {item for origin in relation.origins for item in self.overlapping(origin)}
        ordered = tuple(sorted(found, key=lambda item: (item.source, item.label)))
        declared = union(item.source for item in ordered)
        holes = union(
            unassigned for origin in relation.origins for unassigned in subtract(origin, declared)
        )
        return OutputAnnotations(target, ordered, holes, relation.control)

    def for_label(self, label: str) -> tuple[AnnotatedOutput, ...]:
        return tuple(self.project(item) for item in self.items if item.label == label)
