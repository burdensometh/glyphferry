"""Controlled byte sources and exact read boundaries for session adapters."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from typing import BinaryIO, Iterable, Iterator

from glyphferry.spans.model import ByteRange


@dataclass(frozen=True, slots=True)
class InputChunk:
    extent: ByteRange
    data: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.data, bytes) or len(self.extent) != len(self.data):
            raise ValueError("chunk size does not match its bytes")


def partition(data: bytes, sizes: Iterable[int]) -> Iterator[InputChunk]:
    """Yield the requested prefix cuts, followed by any remaining input."""
    cursor = 0
    for size in sizes:
        if type(size) is not int or size < 0:
            raise ValueError("chunk sizes must be nonnegative integers")
        end = min(len(data), cursor + size)
        yield InputChunk(ByteRange(cursor, end), data[cursor:end])
        cursor = end
    if cursor < len(data):
        yield InputChunk(ByteRange(cursor, len(data)), data[cursor:])


def read_chunks(
    stream: BinaryIO,
    *,
    block_size: int = 65536,
    start: int = 0,
    exact_length: int | None = None,
) -> Iterator[InputChunk]:
    """Use the supplied physical coordinate without seeking the stream."""
    if type(block_size) is not int or block_size <= 0:
        raise ValueError("block size must be positive")
    if type(start) is not int or start < 0:
        raise ValueError("start must be a nonnegative offset")
    if exact_length is not None and (type(exact_length) is not int or exact_length < 0):
        raise ValueError("exact length must be nonnegative")
    cursor = start
    limit = None if exact_length is None else start + exact_length
    while limit is None or cursor < limit:
        requested = block_size if limit is None else min(block_size, limit - cursor)
        data = stream.read(requested)
        if not isinstance(data, bytes):
            raise TypeError("source must be a blocking binary stream")
        if len(data) > requested:
            raise OSError("source returned more bytes than requested")
        if not data:
            if limit is not None:
                raise EOFError(f"input ended at {cursor}, expected {limit}")
            return
        end = cursor + len(data)
        yield InputChunk(ByteRange(cursor, end), data)
        cursor = end


class SourceCapture:
    """Contiguous source ledger and streaming fingerprint."""

    def __init__(self, keep_bytes: bool, hasher=None) -> None:
        self._stored: bytearray | None = bytearray() if keep_bytes else None
        self._hash = sha256() if hasher is None else hasher
        self._size = 0

    @classmethod
    def resumed(cls, size: int, hasher) -> "SourceCapture":
        """A byte-free capture continued from a portable hash state."""
        if type(size) is not int or size < 0:
            raise ValueError("capture size must be a nonnegative integer")
        capture = cls(False, hasher)
        capture._size = size
        return capture

    @property
    def size(self) -> int:
        return self._size

    @property
    def digest(self) -> str:
        return self._hash.hexdigest()

    @property
    def hasher(self):
        """The live digest object, so a session can export a portable state."""
        return self._hash

    def append(self, chunk: InputChunk) -> None:
        if chunk.extent.start != self._size:
            raise ValueError(f"expected input offset {self._size}")
        self._hash.update(chunk.data)
        self._size = chunk.extent.end
        if self._stored is not None:
            self._stored.extend(chunk.data)

    def copy_bytes(self) -> bytes | None:
        return None if self._stored is None else bytes(self._stored)
