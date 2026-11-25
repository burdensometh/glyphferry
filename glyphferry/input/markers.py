"""Physical marker inspection for controlled source windows."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from glyphferry.input.chunks import InputChunk
from glyphferry.input.profile import Encoding, MARKERS
from glyphferry.spans.model import ByteRange


@dataclass(frozen=True, slots=True)
class MarkerOccurrence:
    kind: Encoding
    extent: ByteRange
    bytes: bytes

    @property
    def initial(self) -> bool:
        return self.extent.start == 0


@dataclass(frozen=True, slots=True)
class MarkerReport:
    examined: ByteRange
    matches: tuple[MarkerOccurrence, ...]
    omitted: int


def survey_markers(chunks: Iterable[InputChunk], *, max_matches: int = 1024) -> MarkerReport:
    """Find literal marker byte patterns, including across caller chunk cuts."""
    if type(max_matches) is not int or max_matches < 0:
        raise ValueError("max_matches must be nonnegative")
    position = None
    start = None
    tail = b""
    seen = []
    omitted = 0
    width = max(map(len, MARKERS.values()))
    for chunk in chunks:
        if position is None:
            position = start = chunk.extent.start
        if chunk.extent.start != position:
            raise ValueError("marker survey requires contiguous input chunks")
        joined = tail + chunk.data
        base = position - len(tail)
        matches = []
        for encoding, marker in MARKERS.items():
            cursor = 0
            while (index := joined.find(marker, cursor)) != -1:
                cursor = index + 1
                end = index + len(marker)
                if end > len(tail):
                    matches.append(MarkerOccurrence(encoding, ByteRange(base + index, base + end), marker))
        for item in sorted(matches, key=lambda match: match.extent):
            if len(seen) >= max_matches:
                omitted += 1
            else:
                seen.append(item)
        position = chunk.extent.end
        tail = joined[-(width - 1):]
    if position is None:
        position = start = 0
    return MarkerReport(ByteRange(start, position), tuple(seen), omitted)
