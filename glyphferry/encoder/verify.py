"""Compare target byte slices against archived target atoms."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from typing import BinaryIO, Iterable

from glyphferry.encoder.inspection import TargetBoundary, TargetLayout
from glyphferry.input.chunks import read_chunks
from glyphferry.spans.model import ByteRange, OutputEvent


@dataclass(frozen=True, slots=True)
class TargetDamage:
    extent: ByteRange
    expected: bytes
    observed: bytes
    event: OutputEvent


@dataclass(frozen=True, slots=True)
class SliceCheck:
    requested: ByteRange
    start_state: TargetBoundary
    end_state: TargetBoundary
    observed_size: int
    observed_digest: str
    events_examined: int
    damage: tuple[TargetDamage, ...]
    omitted_damage: int

    @property
    def clean(self) -> bool:
        return not self.damage and not self.omitted_damage


class TargetSliceVerifier:
    """Read a physical selection without expanding partial atoms or rewriting bytes."""

    def __init__(self, layout: TargetLayout, source: BinaryIO) -> None:
        if source.seek(0, 2) != layout.extent.end:
            raise ValueError("target file size disagrees with frozen layout")
        self.layout = layout
        self.source = source

    def _get(self, span: ByteRange) -> bytes:
        if self.source.seek(span.start) != span.start:
            raise OSError("target seek did not reach its requested position")
        return b"".join(part.data for part in read_chunks(self.source, exact_length=len(span)))

    def _parts(self, span: ByteRange) -> Iterable[tuple[OutputEvent, ByteRange]]:
        for event in self.layout.events:
            if event.extent.start >= span.end:
                break
            part = event.extent.intersection(span)
            if part is not None:
                yield event, part

    def check(self, span: ByteRange, *, max_damage: int = 100) -> SliceCheck:
        if type(max_damage) is not int or max_damage < 0:
            raise ValueError("damage count limit must be nonnegative")
        if not self.layout.extent.contains(span):
            raise ValueError("slice outside target layout")
        digest = sha256()
        width = 0
        events = 0
        damages = []
        omitted = 0
        for event, part in self._parts(span):
            observed = self._get(part)
            expected = event.raw[part.start - event.extent.start:part.end - event.extent.start]
            digest.update(observed)
            width += len(observed)
            events += 1
            if expected != observed:
                if len(damages) < max_damage:
                    damages.append(TargetDamage(part, expected, observed, event))
                else:
                    omitted += 1
        if width != len(span):
            raise OSError("target read did not cover the requested selection")
        return SliceCheck(
            span, self.layout.boundary_at(span.start), self.layout.boundary_at(span.end),
            width, digest.hexdigest(), events, tuple(damages), omitted,
        )
