"""Distinguish unlinked input controls from input lost by conversion."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from enum import Enum
from typing import Iterable

from glyphferry.spans.index import SpanIndex
from glyphferry.spans.model import ByteRange, Diagnostic, SourceKind, union


class GapKind(str, Enum):
    MARKER = "marker"
    SHIFT = "shift"
    MALFORMED = "malformed"
    UNTRACED_SCALAR = "untraced-scalar"


_SOURCE_GAPS = {
    SourceKind.MARKER: GapKind.MARKER,
    SourceKind.SHIFT: GapKind.SHIFT,
    SourceKind.MALFORMED: GapKind.MALFORMED,
    SourceKind.SCALAR: GapKind.UNTRACED_SCALAR,
}


@dataclass(frozen=True, slots=True)
class Gap:
    extent: ByteRange
    kind: GapKind
    reasons: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class GapReport:
    query: ByteRange
    pieces: tuple[Gap, ...]
    total_by_kind: tuple[tuple[GapKind, int], ...]

    @property
    def unexplained(self) -> tuple[ByteRange, ...]:
        return union(item.extent for item in self.pieces if item.kind is GapKind.UNTRACED_SCALAR)

    @property
    def stripped(self) -> tuple[ByteRange, ...]:
        return union(item.extent for item in self.pieces if item.kind in (GapKind.MARKER, GapKind.SHIFT))

    @property
    def malformed(self) -> tuple[ByteRange, ...]:
        return union(item.extent for item in self.pieces if item.kind is GapKind.MALFORMED)


class GapInspector:
    """Classify exact source gaps against event ownership and decoder diagnostics."""

    def __init__(self, index: SpanIndex, diagnostics: Iterable[Diagnostic] = ()) -> None:
        self.index = index
        self._reasons: dict[ByteRange, set[str]] = {}
        for item in diagnostics:
            if item.stage != "decode":
                continue
            for origin in item.origins:
                if not index.source.extent.contains(origin):
                    raise ValueError("diagnostic is outside indexed source")
                for parent in index.source.overlapping(origin):
                    if parent.kind is not SourceKind.MALFORMED:
                        raise ValueError("decode diagnostic refers to a nonmalformed event")
                    self._reasons.setdefault(parent.extent, set()).add(item.reason)

    def inspect(self, source: ByteRange) -> GapReport:
        projection = self.index.from_source(source)
        pieces = []
        counts: Counter[GapKind] = Counter()
        for unmapped in projection.unmapped:
            for parent in self.index.source.overlapping(unmapped):
                extent = parent.extent.intersection(unmapped)
                if extent is None:
                    continue
                reasons = set(self._reasons.get(parent.extent, ()))
                if parent.reason:
                    reasons.add(parent.reason)
                kind = _SOURCE_GAPS[parent.kind]
                counts[kind] += len(extent)
                pieces.append(Gap(extent, kind, tuple(sorted(reasons))))
        if sum(counts.values()) != sum(map(len, projection.unmapped)):
            raise AssertionError("gap classification does not cover the projected source")
        return GapReport(source, tuple(pieces), tuple(sorted(counts.items())))


@dataclass(frozen=True, slots=True)
class ControlRun:
    target: ByteRange
    kinds: tuple[str, ...]


def control_runs(index: SpanIndex, extent: ByteRange) -> tuple[ControlRun, ...]:
    """Group adjacent target controls without placing payload bytes in their runs."""
    projection = index.from_output(extent)
    runs = []
    for span in projection.control:
        kinds = tuple(event.kind.value for event in index.output.overlapping(span))
        runs.append(ControlRun(span, kinds))
    return tuple(runs)
