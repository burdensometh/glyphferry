"""Blocking target sink adapters with explicit short-write receipts."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from typing import BinaryIO

from glyphferry.spans.model import ByteRange


@dataclass(frozen=True, slots=True)
class WriteReceipt:
    extent: ByteRange
    digest: str


class PartialWrite(OSError):
    def __init__(self, accepted: ByteRange, intended: ByteRange) -> None:
        self.accepted = accepted
        self.intended = intended
        super().__init__(
            f"target accepted {accepted.end - accepted.start} "
            f"of {intended.end - intended.start} bytes at {intended.start}"
        )


class TargetSink:
    """Advance position only for bytes confirmed by a successful write call."""

    def __init__(self, writer: BinaryIO, start: int = 0) -> None:
        ByteRange(start, start)
        self.writer = writer
        self.position = start
        self._hash = sha256()
        self.failed = False

    @property
    def digest(self) -> str:
        return self._hash.hexdigest()

    def write(self, data: bytes) -> WriteReceipt:
        if self.failed:
            raise OSError("target sink previously failed")
        if not isinstance(data, bytes):
            raise TypeError("target data must be bytes")
        start = self.position
        expected = ByteRange(start, start + len(data))
        view = memoryview(data)
        cursor = 0
        try:
            while cursor < len(data):
                count = self.writer.write(view[cursor:])
                if type(count) is not int or not 0 < count <= len(data) - cursor:
                    raise OSError(f"invalid target write count {count!r}")
                self._hash.update(view[cursor:cursor + count])
                cursor += count
                self.position += count
        except Exception as error:
            self.failed = True
            raise PartialWrite(ByteRange(start, self.position), expected) from error
        return WriteReceipt(expected, sha256(data).hexdigest())

    def flush(self) -> None:
        if self.failed:
            raise OSError("target sink previously failed")
        try:
            self.writer.flush()
        except Exception:
            self.failed = True
            raise
