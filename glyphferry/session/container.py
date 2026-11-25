"""Length-delimited archive container with named, digested sections."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from struct import Struct
from typing import BinaryIO, Iterator

from glyphferry.session.wire import WireError


MAGIC = b"GLYPHFRY\x01"
_HEADER = Struct(">BQ32s")


@dataclass(frozen=True, slots=True)
class ArchiveLimits:
    metadata: int = 1 << 20
    source: int = 128 << 20
    target: int = 128 << 20
    trace: int = 512 << 20

    def __post_init__(self) -> None:
        for amount in (self.metadata, self.source, self.target, self.trace):
            if type(amount) is not int or amount < 0:
                raise ValueError("section limits must be nonnegative integers")
            if amount >= 1 << 64:
                raise ValueError("section limit exceeds the wire length field")


@dataclass(frozen=True, slots=True)
class ArchiveSections:
    metadata: bytes
    source: bytes
    target: bytes
    trace: bytes


def _sections(limits: ArchiveLimits) -> Iterator[tuple[int, str, int]]:
    yield 1, "metadata", limits.metadata
    yield 2, "source", limits.source
    yield 3, "target", limits.target
    yield 4, "trace", limits.trace


def _read_exact(stream: BinaryIO, size: int, label: str) -> bytes:
    blocks = bytearray()
    while len(blocks) < size:
        wanted = min(size - len(blocks), 65536)
        block = stream.read(wanted)
        if not isinstance(block, bytes):
            raise WireError(f"{label}: expected blocking binary source")
        if not block:
            raise WireError(f"{label}: unexpected end of input")
        if len(block) > wanted:
            raise WireError(f"{label}: source exceeded requested bytes")
        blocks.extend(block)
    return bytes(blocks)


def _write_exact(stream: BinaryIO, data: bytes) -> int:
    view = memoryview(data)
    position = 0
    while position < len(view):
        written = stream.write(view[position:])
        if type(written) is not int or not 0 < written <= len(view) - position:
            raise OSError(f"invalid archive write count {written!r}")
        position += written
    return position


def write_container(
    stream: BinaryIO, sections: ArchiveSections, limits: ArchiveLimits = ArchiveLimits(),
) -> int:
    # Validate every size before writing to a caller-owned stream.
    entries = []
    for section_id, name, limit in _sections(limits):
        data = getattr(sections, name)
        if not isinstance(data, bytes) or len(data) > limit:
            raise WireError(f"{name}: section exceeds configured limit or is not bytes")
        entries.append((section_id, data))
    written = _write_exact(stream, MAGIC)
    for section_id, data in entries:
        header = _HEADER.pack(section_id, len(data), sha256(data).digest())
        written += _write_exact(stream, header)
        written += _write_exact(stream, data)
    return written


def read_container(stream: BinaryIO, limits: ArchiveLimits = ArchiveLimits()) -> ArchiveSections:
    if _read_exact(stream, len(MAGIC), "magic") != MAGIC:
        raise WireError("bad archive magic or unsupported wire version")
    content = {}
    for expected_id, name, limit in _sections(limits):
        header = _read_exact(stream, _HEADER.size, f"{name} header")
        section_id, size, expected_digest = _HEADER.unpack(header)
        if section_id != expected_id:
            raise WireError(f"{name}: unexpected section id {section_id}")
        if size > limit:
            raise WireError(f"{name}: declared section length exceeds configured limit")
        data = _read_exact(stream, size, name)
        if sha256(data).digest() != expected_digest:
            raise WireError(f"{name}: section digest mismatch")
        content[name] = data
    if stream.read(1) != b"":
        raise WireError("trailing data after archive")
    return ArchiveSections(**content)
