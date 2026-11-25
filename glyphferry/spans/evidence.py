"""Structured evidence for byte reconciliation and explanation."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from hashlib import sha256

from glyphferry.spans.index import SpanIndex
from glyphferry.spans.model import ByteRange, OutputEvent, SourceEvent, subtract, union


@dataclass(frozen=True, slots=True)
class DirectionalBytes:
    total: int
    by_kind: tuple[tuple[str, int], ...]
    digest: str


@dataclass(frozen=True, slots=True)
class RelationSummary:
    source: DirectionalBytes
    output: DirectionalBytes
    unmapped: tuple[ByteRange, ...]
    reused_origins: tuple[ByteRange, ...]
    reordered_at: tuple[int, ...]


def _layout(events: tuple[SourceEvent, ...] | tuple[OutputEvent, ...]) -> DirectionalBytes:
    counts: Counter[str] = Counter()
    digest = sha256()
    length = 0
    for event in events:
        amount = len(event.raw)
        counts[event.kind.value] += amount
        digest.update(event.raw)
        length += amount
    return DirectionalBytes(length, tuple(sorted(counts.items())), digest.hexdigest())


def _shared_origin(output_events: tuple[OutputEvent, ...]) -> tuple[ByteRange, ...]:
    """Sweep boundaries, collecting source bytes referenced by multiple events."""
    changes: Counter[int] = Counter()
    for event in output_events:
        for origin in event.origins:
            changes[origin.start] += 1
            changes[origin.end] -= 1
    shared = []
    open_count = 0
    previous = None
    for boundary in sorted(changes):
        if previous is not None and open_count > 1:
            shared.append(ByteRange(previous, boundary))
        open_count += changes[boundary]
        previous = boundary
    return union(shared)


def summarize(index: SpanIndex) -> RelationSummary:
    source = index.source.events
    output = index.output.events
    covered = [origin for event in output for origin in event.origins]
    reordered_at = []
    latest = -1
    for event in output:
        if event.origins:
            earliest = event.origins[0].start
            if earliest < latest:
                reordered_at.append(event.extent.start)
            latest = max(latest, earliest)
    return RelationSummary(
        _layout(source),
        _layout(output),
        subtract(index.source.extent, covered),
        _shared_origin(output),
        tuple(reordered_at),
    )


@dataclass(frozen=True, slots=True)
class ByteDisagreement:
    span: ByteRange
    expected: bytes
    actual: bytes


def first_disagreement(
    expected: bytes, actual: bytes, *, context: int = 16,
) -> ByteDisagreement | None:
    """Identify the first unequal run and preserve bounded context bytes."""
    if type(context) is not int or context < 1:
        raise ValueError("context must be a positive integer")
    if expected == actual:
        return None
    shared = min(len(expected), len(actual))
    start = next((index for index in range(shared) if expected[index] != actual[index]), shared)
    limit = min(max(len(expected), len(actual)), start + context)
    return ByteDisagreement(ByteRange(start, limit), expected[start:limit], actual[start:limit])
