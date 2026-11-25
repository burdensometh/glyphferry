"""Seekable publication of independent record archives and their delivery bytes.

A package preserves failed record slots as source gaps. Every good record can be
loaded independently without deserializing its neighbors.
"""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from hashlib import sha256
from io import BytesIO
from struct import Struct
from typing import BinaryIO, Sequence

from glyphferry.input.profile import Encoding
from glyphferry.input.records import Record, RecordLayout
from glyphferry.session.archive import read_archive, write_archive
from glyphferry.session.batch import BatchItem, ConvertedRecord
from glyphferry.session.container import ArchiveLimits
from glyphferry.session.wire import (
    WireError, count, decode_json, digest, encode_json, object_fields, read_extent, sequence, text,
)
from glyphferry.spans.delivery import BatchIndex, Segment
from glyphferry.spans.model import ByteRange


_MAGIC = b"GFRECORD\x01"
_FOOT = Struct(">Q32s")
_FOOT_SIZE = _FOOT.size
_KEYS = (
    "name", "source", "encoding", "source_sha256", "archive", "archive_sha256",
    "target", "failure",
)


@dataclass(frozen=True, slots=True)
class PackageLimits:
    index_bytes: int = 32 << 20
    records: int = 100_000
    archive_bytes: int = 512 << 20

    def __post_init__(self) -> None:
        for value in (self.index_bytes, self.records, self.archive_bytes):
            if type(value) is not int or value < 0:
                raise ValueError("package limits must be nonnegative integers")


@dataclass(frozen=True, slots=True)
class PackageEntry:
    record: Record
    archive: ByteRange | None
    archive_sha256: str | None
    target: ByteRange | None
    failure: str | None

    def __post_init__(self) -> None:
        if self.failure is not None:
            if not self.failure or any(
                item is not None for item in (self.archive, self.archive_sha256, self.target)
            ):
                raise ValueError("failure slot cannot carry delivery evidence")
        else:
            if self.archive is None or not self.archive or self.target is None:
                raise ValueError("successful record requires archive and target ranges")
            digest(self.archive_sha256)


def _pack(entry: PackageEntry) -> dict:
    record = entry.record
    return {
        "name": record.name,
        "source": _pack_range(record.extent),
        "encoding": None if record.encoding is None else record.encoding.value,
        "source_sha256": record.source_sha256,
        "archive": _pack_range(entry.archive),
        "archive_sha256": entry.archive_sha256,
        "target": _pack_range(entry.target),
        "failure": entry.failure,
    }


def _pack_range(extent: ByteRange | None) -> list[int] | None:
    if extent is None:
        return None
    return [extent.start, extent.end]


def _unpack(value) -> PackageEntry:
    body = object_fields(value, _KEYS)
    encoding = None if body["encoding"] is None else Encoding(text(body["encoding"]))
    record = Record(text(body["name"]), read_extent(body["source"]), encoding, body["source_sha256"])
    return PackageEntry(
        record,
        None if body["archive"] is None else read_extent(body["archive"]),
        body["archive_sha256"],
        None if body["target"] is None else read_extent(body["target"]),
        None if body["failure"] is None else text(body["failure"]),
    )


class _PackageWriter:
    def __init__(
        self, stream: BinaryIO, limits: PackageLimits, archive_limits: ArchiveLimits,
    ) -> None:
        self.stream = stream
        self.limits = limits
        self.archive_limits = archive_limits
        self.cursor = 0
        self.target_cursor = 0
        self.index: list[PackageEntry] = []

    def _emit(self, data: bytes) -> ByteRange:
        start = self.cursor
        view = memoryview(data)
        position = 0
        while position < len(view):
            count = self.stream.write(view[position:])
            if type(count) is not int or not 0 < count <= len(view) - position:
                raise OSError(f"invalid package write count {count!r}")
            position += count
            self.cursor += count
        return ByteRange(start, self.cursor)

    def _record(self, item: BatchItem) -> PackageEntry:
        if item.converted is None:
            message = str(item.error) or type(item.error).__name__
            return PackageEntry(item.record, None, None, None, message)
        if item.converted.record != item.record:
            raise ValueError("batch item belongs to a different record")
        buffer = BytesIO()
        write_archive(buffer, item.converted.archive, limits=self.archive_limits)
        data = buffer.getvalue()
        if len(data) > self.limits.archive_bytes:
            raise WireError("record archive exceeds package limit")
        extent = self._emit(data)
        width = item.converted.archive.result.counters.emitted_bytes
        target = ByteRange(self.target_cursor, self.target_cursor + width)
        self.target_cursor = target.end
        return PackageEntry(item.record, extent, sha256(data).hexdigest(), target, None)

    def write(self, items: Sequence[BatchItem]) -> int:
        if len(items) > self.limits.records:
            raise WireError("record count exceeds package limit")
        layout = RecordLayout(tuple(item.record for item in items))
        self._emit(_MAGIC)
        for item in items:
            self.index.append(self._record(item))
        index = encode_json({
            "version": 1,
            "source": layout.total,
            "target": self.target_cursor,
            "records": [_pack(entry) for entry in self.index],
        })
        if len(index) > self.limits.index_bytes:
            raise WireError("record index exceeds package limit")
        self._emit(index)
        self._emit(_FOOT.pack(len(index), sha256(index).digest()))
        return self.cursor


def write_package(
    stream: BinaryIO,
    items: Sequence[BatchItem],
    *,
    limits: PackageLimits = PackageLimits(),
    archive_limits: ArchiveLimits = ArchiveLimits(),
) -> int:
    return _PackageWriter(stream, limits, archive_limits).write(items)


class PackageReader:
    """A package is a frozen file at byte zero. The caller owns its stream."""

    def __init__(
        self,
        stream: BinaryIO,
        *,
        limits: PackageLimits = PackageLimits(),
        archive_limits: ArchiveLimits = ArchiveLimits(),
    ) -> None:
        self.stream = stream
        self.limits = limits
        self.archive_limits = archive_limits
        index, start = self._read_index()
        try:
            header = object_fields(decode_json(index), ("version", "source", "target", "records"))
            if count(header["version"]) != 1:
                raise WireError("unsupported package schema version")
            rows = sequence(header["records"])
            if len(rows) > limits.records:
                raise WireError("record count exceeds package limit")
            self.entries = tuple(_unpack(row) for row in rows)
            self.source_bytes = count(header["source"])
            self.target_bytes = count(header["target"])
            self._validate_layout(start)
        except WireError:
            raise
        except (TypeError, ValueError) as error:
            raise WireError(f"invalid package index: {error}") from error
        self._names = {item.record.name: item for item in self.entries}
        self._targets = tuple(item for item in self.entries if item.target)
        self._ends = tuple(item.target.end for item in self._targets)

    def _read(self, extent: ByteRange) -> bytes:
        if self.stream.seek(extent.start) != extent.start:
            raise WireError("package seek disagrees with requested coordinate")
        data = bytearray()
        while len(data) < len(extent):
            wanted = min(65536, len(extent) - len(data))
            block = self.stream.read(wanted)
            if not isinstance(block, bytes) or not block or len(block) > wanted:
                raise WireError(f"short or non-binary package read at {extent.start + len(data)}")
            data.extend(block)
        return bytes(data)

    def _read_index(self) -> tuple[bytes, int]:
        size = self.stream.seek(0, 2)
        if type(size) is not int or size < len(_MAGIC) + _FOOT_SIZE:
            raise WireError("package is truncated")
        if self._read(ByteRange(0, len(_MAGIC))) != _MAGIC:
            raise WireError("invalid package format")
        trailer_start = size - _FOOT_SIZE
        footer = self._read(ByteRange(trailer_start, size))
        length, expected = _FOOT.unpack(footer)
        start = trailer_start - length
        if start < len(_MAGIC) or length > self.limits.index_bytes:
            raise WireError("package index size out of bounds")
        index = self._read(ByteRange(start, trailer_start))
        if sha256(index).digest() != expected:
            raise WireError("package index digest mismatch")
        return index, start

    def _validate_layout(self, index_start: int) -> None:
        layout = RecordLayout(tuple(entry.record for entry in self.entries))
        if layout.total != self.source_bytes:
            raise WireError("package records do not cover the source")
        position = len(_MAGIC)
        target = 0
        for item in self.entries:
            archive = item.archive
            if archive is None:
                continue
            if archive.start != position or archive.end > index_start:
                raise WireError("package archive range out of order")
            if len(archive) > self.limits.archive_bytes:
                raise WireError("record archive exceeds package limit")
            if item.target is None or item.target.start != target:
                raise WireError("package delivery range out of order")
            position = archive.end
            target = item.target.end
        if (position, target) != (index_start, self.target_bytes):
            raise WireError("package records do not cover the archive or target")

    def entry(self, name: str) -> PackageEntry:
        return self._names[name]

    def load(self, name: str) -> ConvertedRecord:
        item = self.entry(name)
        if item.archive is None or item.target is None:
            raise WireError(f"{name!r} failed conversion: {item.failure}")
        data = self._read(item.archive)
        if sha256(data).hexdigest() != item.archive_sha256:
            raise WireError(f"{name!r} archive digest mismatch")
        result = ConvertedRecord(item.record, read_archive(BytesIO(data), limits=self.archive_limits))
        if result.archive.result.counters.emitted_bytes != len(item.target):
            raise WireError(f"{name!r} target range does not match archive")
        return result

    def read_target(self, extent: ByteRange) -> bytes:
        if not ByteRange(0, self.target_bytes).contains(extent):
            raise ValueError("target query outside package")
        if not extent:
            return b""
        output = bytearray()
        for item in self._targets[bisect_right(self._ends, extent.start):]:
            if item.target.start >= extent.end:
                break
            local = item.target.intersection(extent).shift(-item.target.start)
            result = self.load(item.record.name).archive.result
            output.extend(result.target[local.start:local.end])
        return bytes(output)

    def build_index(self) -> BatchIndex:
        segments = []
        for item in self.entries:
            if item.target is not None:
                archive = self.load(item.record.name).archive
                segments.append(Segment(item.record.name, item.record.extent, item.target, archive.index()))
        return BatchIndex(segments, self.source_bytes, self.target_bytes)
