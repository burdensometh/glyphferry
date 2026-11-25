"""Seek directly to physical source records and independently verify their bytes."""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from hashlib import sha256
from typing import BinaryIO, Iterator

from glyphferry.input.chunks import InputChunk, read_chunks
from glyphferry.input.records import Record, RecordLayout, RecordReadError
from glyphferry.spans.model import ByteRange


@dataclass(frozen=True, slots=True)
class RecordSnapshot:
    record: Record
    payload: bytes
    sha256: str

    def __post_init__(self) -> None:
        if len(self.payload) != len(self.record.extent):
            raise ValueError("snapshot is not complete")
        if sha256(self.payload).hexdigest() != self.sha256:
            raise ValueError("snapshot digest disagrees with payload")


class SeekableRecords:
    """Random, non-overlapping access to a declared contiguous source file."""

    def __init__(self, stream: BinaryIO, layout: RecordLayout) -> None:
        self.stream = stream
        self.layout = layout
        self.extent = ByteRange(0, layout.total)
        if stream.seek(0, 2) != layout.total:
            raise ValueError("file length differs from declared record layout")
        self._named = {item.name: item for item in layout.records}
        self._ends = tuple(item.extent.end for item in layout.records)

    def locate(self, position: int) -> Record:
        if type(position) is not int or not 0 <= position < self.extent.end:
            raise IndexError(position)
        return self.layout.records[bisect_right(self._ends, position)]

    def overlapping(self, extent: ByteRange) -> Iterator[tuple[Record, ByteRange]]:
        if not self.extent.contains(extent):
            raise ValueError("source query outside layout")
        if not extent:
            return
        start = bisect_right(self._ends, extent.start)
        for record in self.layout.records[start:]:
            if record.extent.start >= extent.end:
                break
            shared = extent.intersection(record.extent)
            if shared is not None:
                yield record, shared

    def _chunks(self, extent: ByteRange, block_size: int) -> Iterator[InputChunk]:
        if self.stream.seek(extent.start) != extent.start:
            raise OSError("source seek reached an unexpected offset")
        return read_chunks(
            self.stream, block_size=block_size, start=extent.start, exact_length=len(extent)
        )

    def slice(self, extent: ByteRange, *, block_size: int = 65536) -> bytes:
        if not self.extent.contains(extent):
            raise ValueError("source query outside layout")
        return b"".join(chunk.data for chunk in self._chunks(extent, block_size))

    def read(
        self, name: str, *, block_size: int = 65536, max_size: int = 128 << 20,
    ) -> RecordSnapshot:
        if type(max_size) is not int or max_size < 0:
            raise ValueError("max_size must be nonnegative")
        record = self._named[name]
        if len(record.extent) > max_size:
            raise RecordReadError(record, "record exceeds capture limit", consumed=0)
        data = bytearray()
        digest = sha256()
        try:
            for chunk in self._chunks(record.extent, block_size):
                data.extend(chunk.data)
                digest.update(chunk.data)
        except (EOFError, OSError, TypeError) as error:
            raise RecordReadError(record, str(error), consumed=len(data)) from error
        actual = digest.hexdigest()
        if record.source_sha256 is not None and actual != record.source_sha256:
            raise RecordReadError(record, "record digest mismatch", consumed=len(data))
        return RecordSnapshot(record, bytes(data), actual)
