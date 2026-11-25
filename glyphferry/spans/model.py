"""Byte coordinates and provenance shared by the processing stages."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Iterable


@dataclass(frozen=True, slots=True, order=True)
class ByteRange:
    """Zero-based half-open byte interval."""

    start: int
    end: int

    def __post_init__(self) -> None:
        if type(self.start) is not int or type(self.end) is not int:
            raise TypeError("byte coordinates must be integers")
        if not 0 <= self.start <= self.end:
            raise ValueError("invalid byte interval")

    def __len__(self) -> int:
        return self.end - self.start

    def overlaps(self, other: ByteRange) -> bool:
        return max(self.start, other.start) < min(self.end, other.end)

    def intersection(self, other: ByteRange) -> ByteRange | None:
        if not self.overlaps(other):
            return None
        return ByteRange(max(self.start, other.start), min(self.end, other.end))

    def shift(self, delta: int) -> ByteRange:
        return ByteRange(self.start + delta, self.end + delta)

    def contains(self, other: ByteRange) -> bool:
        return self.start <= other.start <= other.end <= self.end


def union(ranges: Iterable[ByteRange]) -> tuple[ByteRange, ...]:
    """Coalesce touching intervals without changing the represented byte set."""
    merged: list[ByteRange] = []
    for current in sorted(ranges):
        if not current:
            continue
        if merged and current.start <= merged[-1].end:
            previous = merged[-1]
            merged[-1] = ByteRange(previous.start, max(previous.end, current.end))
        else:
            merged.append(current)
    return tuple(merged)


def subtract(base: ByteRange, covered: Iterable[ByteRange]) -> tuple[ByteRange, ...]:
    result = []
    cursor = base.start
    for item in union(covered):
        overlap = base.intersection(item)
        if overlap is None:
            continue
        if cursor < overlap.start:
            result.append(ByteRange(cursor, overlap.start))
        cursor = overlap.end
    if cursor < base.end:
        result.append(ByteRange(cursor, base.end))
    return tuple(result)


class SourceKind(str, Enum):
    MARKER = "marker"
    SHIFT = "shift"
    SCALAR = "scalar"
    MALFORMED = "malformed"


class OutputKind(str, Enum):
    PREAMBLE = "preamble"
    SHIFT = "shift"
    SCALAR = "scalar"
    FALLBACK = "fallback"
    TERMINATOR = "terminator"


@dataclass(frozen=True, slots=True)
class SourceEvent:
    extent: ByteRange
    kind: SourceKind
    raw: bytes
    text: str = ""
    reason: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.extent, ByteRange) or not isinstance(self.kind, SourceKind):
            raise TypeError("invalid source event metadata")
        if not isinstance(self.raw, bytes) or not self.raw or len(self.raw) != len(self.extent):
            raise ValueError("source event must cover its nonempty bytes")
        if not isinstance(self.text, str) or not isinstance(self.reason, str):
            raise TypeError("source event text and reason must be strings")
        if self.kind is SourceKind.SCALAR:
            if len(self.text) != 1 or 0xD800 <= ord(self.text) <= 0xDFFF:
                raise ValueError("source scalar event requires a Unicode scalar")
        elif self.text:
            raise ValueError("control or malformed source event carries text")
        if (self.kind is SourceKind.MALFORMED) != bool(self.reason):
            raise ValueError("only a malformed source event has a reason")


@dataclass(frozen=True, slots=True)
class Scalar:
    char: str
    origins: tuple[ByteRange, ...]

    def __post_init__(self) -> None:
        if len(self.char) != 1 or 0xD800 <= ord(self.char) <= 0xDFFF:
            raise ValueError("expected a Unicode scalar")
        if not self.origins or self.origins != union(self.origins):
            raise ValueError("expected normalized nonempty source intervals")


@dataclass(frozen=True, slots=True)
class OutputEvent:
    extent: ByteRange
    kind: OutputKind
    raw: bytes
    origins: tuple[ByteRange, ...] = ()
    requested: str = ""
    rendered: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.extent, ByteRange) or not isinstance(self.kind, OutputKind):
            raise TypeError("invalid output event metadata")
        if not isinstance(self.raw, bytes) or not self.raw or len(self.raw) != len(self.extent):
            raise ValueError("output event must cover its nonempty bytes")
        if not isinstance(self.requested, str) or not isinstance(self.rendered, str):
            raise TypeError("output event text must be strings")
        if self.origins != union(self.origins):
            raise ValueError("output origins must be coalesced and ordered")
        if self.kind in (OutputKind.SCALAR, OutputKind.FALLBACK):
            if not self.origins or not self.requested or not self.rendered:
                raise ValueError("payload requires source and character data")
            if len(self.requested) != 1 or len(self.rendered) != 1:
                raise ValueError("baseline output events each represent one scalar")
            if (self.kind is OutputKind.SCALAR) != (self.requested == self.rendered):
                raise ValueError("output event kind conflicts with rendered character")
        elif self.origins or self.requested or self.rendered:
            raise ValueError("output control bytes cannot carry payload metadata")


@dataclass(frozen=True, slots=True)
class Diagnostic:
    stage: str
    reason: str
    origins: tuple[ByteRange, ...]
    raw: bytes = b""
    character: str = ""

    def __post_init__(self) -> None:
        if self.stage not in ("decode", "encode") or not self.reason:
            raise ValueError("invalid diagnostic kind")
        if not self.origins or self.origins != union(self.origins):
            raise ValueError("diagnostic origins must be nonempty and ordered")
        if self.stage == "decode" and (not self.raw or self.character):
            raise ValueError("decode diagnostic requires original bytes")
        if self.stage == "encode" and (self.raw or len(self.character) != 1):
            raise ValueError("encode diagnostic requires the unrepresentable scalar")
