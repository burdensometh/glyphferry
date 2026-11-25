"""Compare frozen conversions in original source coordinates."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Iterable

from glyphferry.session.archive import Archive, validate_structure
from glyphferry.spans.evidence import ByteDisagreement, first_disagreement
from glyphferry.spans.index import SpanIndex
from glyphferry.spans.model import ByteRange, OutputEvent, SourceEvent, union


class ChangeKind(str, Enum):
    DECODED = "decoded"
    RENDERED = "rendered"
    ORIGINS = "origins"
    MATERIAL = "material"


@dataclass(frozen=True, slots=True)
class AffectedEvent:
    extent: ByteRange
    kind: str
    chars: str
    related: tuple[ByteRange, ...]


@dataclass(frozen=True, slots=True)
class SourceChange:
    extent: ByteRange
    kinds: tuple[ChangeKind, ...]
    previous_source: tuple[AffectedEvent, ...]
    current_source: tuple[AffectedEvent, ...]
    previous_output: tuple[AffectedEvent, ...]
    current_output: tuple[AffectedEvent, ...]


@dataclass(frozen=True, slots=True)
class Comparison:
    changes: tuple[SourceChange, ...]
    target_difference: ByteDisagreement | None
    control_difference: bool
    omitted_changes: int


def _source_event(source: SourceEvent) -> AffectedEvent:
    return AffectedEvent(source.extent, source.kind.value, source.text, ())


def _output_event(output: OutputEvent) -> AffectedEvent:
    return AffectedEvent(output.extent, output.kind.value, output.rendered, output.origins)


def _source_atoms(index: SpanIndex, span: ByteRange) -> tuple[SourceEvent, ...]:
    return index.source.overlapping(span)


def _children(index: SpanIndex, events: Iterable[SourceEvent]) -> tuple[OutputEvent, ...]:
    found = {child for item in events for child in index.children(item)}
    return tuple(sorted(found, key=lambda event: event.extent))


def _compare_span(
    span: ByteRange, previous: SpanIndex, current: SpanIndex,
) -> SourceChange | None:
    left = _source_atoms(previous, span)
    right = _source_atoms(current, span)
    left_outputs = _children(previous, left)
    right_outputs = _children(current, right)
    kinds = []
    if left != right:
        kinds.append(ChangeKind.DECODED)
    if tuple(event.rendered for event in left_outputs) != tuple(
        event.rendered for event in right_outputs
    ):
        kinds.append(ChangeKind.RENDERED)
    if tuple(event.origins for event in left_outputs) != tuple(
        event.origins for event in right_outputs
    ):
        kinds.append(ChangeKind.ORIGINS)
    if tuple((event.kind, event.raw) for event in left_outputs) != tuple(
        (event.kind, event.raw) for event in right_outputs
    ):
        kinds.append(ChangeKind.MATERIAL)
    if not kinds:
        return None
    return SourceChange(
        span,
        tuple(kinds),
        tuple(_source_event(event) for event in left),
        tuple(_source_event(event) for event in right),
        tuple(_output_event(event) for event in left_outputs),
        tuple(_output_event(event) for event in right_outputs),
    )


def _aligned_regions(previous: SpanIndex, current: SpanIndex) -> Iterable[ByteRange]:
    """Use endpoints agreed by both source partitions."""
    extent = current.source.extent
    left = set(previous.source.boundaries(extent))
    common = (end for end in current.source.boundaries(extent) if end in left)
    cursor = 0
    for end in common:
        yield ByteRange(cursor, end)
        cursor = end


def _controls(index: SpanIndex):
    return tuple(
        (event.extent, event.kind, event.raw) for event in index.output.events if not event.origins
    )


def compare_archives(
    previous: Archive, current: Archive, *, max_changes: int = 1000,
) -> Comparison:
    if type(max_changes) is not int or max_changes < 0:
        raise ValueError("max_changes must be nonnegative")
    validate_structure(previous)
    validate_structure(current)
    if previous.result.source != current.result.source:
        raise ValueError("archive comparison requires identical input bytes")
    left = previous.index()
    right = current.index()
    changes = []
    omitted = 0
    for span in _aligned_regions(left, right):
        change = _compare_span(span, left, right)
        if change is None:
            continue
        if len(changes) == max_changes:
            omitted += 1
        else:
            changes.append(change)
    return Comparison(
        tuple(changes),
        first_disagreement(previous.result.target or b"", current.result.target or b""),
        _controls(left) != _controls(right),
        omitted,
    )


def affected_bytes(comparison: Comparison) -> tuple[ByteRange, ...]:
    if comparison.omitted_changes:
        raise ValueError("comparison was truncated")
    return union(change.extent for change in comparison.changes)
