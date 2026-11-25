"""Length-bounded ingress records with sideband source metadata.

Records are used by collectors that already know their stream boundaries.
Their metadata never becomes text input to the decoder.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from typing import BinaryIO, Iterator
import re

from glyphferry.input.chunks import InputChunk, read_chunks
from glyphferry.input.profile import Encoding
from glyphferry.spans.model import ByteRange


_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,95}\Z")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


@dataclass(frozen=True, slots=True)
class Record:
    name: str
    extent: ByteRange
    encoding: Encoding | None = None
    source_sha256: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not _IDENTIFIER.fullmatch(self.name):
            raise ValueError("invalid record name")
        if not isinstance(self.extent, ByteRange):
            raise TypeError("record extent must be a ByteRange")
        if self.encoding is not None and not isinstance(self.encoding, Encoding):
            raise TypeError("record encoding must be an Encoding or None")
        if self.source_sha256 is not None:
            if not isinstance(self.source_sha256, str) or not _DIGEST.fullmatch(self.source_sha256):
                raise ValueError("record input digest must be a lowercase SHA-256")


@dataclass(frozen=True, slots=True)
class RecordLayout:
    records: tuple[Record, ...]

    def __post_init__(self) -> None:
        if type(self.records) is not tuple:
            raise TypeError("records must be a tuple")
        cursor = 0
        names = set()
        for record in self.records:
            if not isinstance(record, Record):
                raise TypeError("expected a Record")
            if record.name in names:
                raise ValueError(f"duplicate record name {record.name!r}")
            if record.extent.start != cursor:
                raise ValueError(f"record {record.name!r} does not continue at {cursor}")
            cursor = record.extent.end
            names.add(record.name)

    @property
    def total(self) -> int:
        return self.records[-1].extent.end if self.records else 0

    def record(self, name: str) -> Record:
        for record in self.records:
            if record.name == name:
                return record
        raise KeyError(name)


class RecordReadError(ValueError):
    def __init__(self, record: Record, reason: str, *, consumed: int) -> None:
        self.record = record
        self.reason = reason
        self.consumed = consumed
        super().__init__(f"{record.name}: {reason} at byte {record.extent.start + consumed}")


class RecordReader:
    """Consume declared records in order and provide per-record source offsets."""

    def __init__(self, source: BinaryIO, layout: RecordLayout, block_size: int = 65536) -> None:
        if type(block_size) is not int or block_size < 1:
            raise ValueError("block size must be a positive integer")
        self.source = source
        self.layout = layout
        self.block_size = block_size
        self.position = 0
        self._next = 0
        self._active = False
        self._failed = False
        self._finished = False

    def next_record(self) -> Record | None:
        if self._active or self._failed or self._finished:
            raise ValueError("record reader cannot select another record")
        if self._next == len(self.layout.records):
            return None
        return self.layout.records[self._next]

    def chunks(self, record: Record) -> Iterator[InputChunk]:
        selected = self.next_record()
        if selected != record or selected is None:
            raise ValueError("record is not next in the declared layout")
        count = 0
        digest = sha256()
        self._active = True
        try:
            for part in read_chunks(
                self.source, block_size=self.block_size, exact_length=len(record.extent)
            ):
                count = part.extent.end
                self.position = record.extent.start + count
                digest.update(part.data)
                yield part
            if record.source_sha256 is not None and digest.hexdigest() != record.source_sha256:
                raise RecordReadError(record, "record digest mismatch", consumed=count)
        except (OSError, TypeError, EOFError) as error:
            self._failed = True
            raise RecordReadError(record, str(error), consumed=count) from error
        except BaseException:
            self._failed = True
            raise
        else:
            self._next += 1
        finally:
            self._active = False

    def finish(self) -> None:
        if self.next_record() is not None:
            raise ValueError("source records remain unread")
        if self.source.read(1) != b"":
            self._failed = True
            raise ValueError(f"undeclared bytes beyond layout at offset {self.position}")
        self._finished = True
