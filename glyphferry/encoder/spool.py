"""File-backed output staging for log consumers that publish on success."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from tempfile import SpooledTemporaryFile
from typing import BinaryIO

from glyphferry.encoder.sink import TargetSink


@dataclass(frozen=True, slots=True)
class StagedReceipt:
    size: int
    sha256: str


class OutputSpool:
    """An owned staging file. Sealing is required before copying bytes out."""

    def __init__(self, *, memory_limit: int = 1 << 20) -> None:
        if type(memory_limit) is not int or memory_limit < 1:
            raise ValueError("memory limit must be a positive integer")
        self._file = SpooledTemporaryFile(max_size=memory_limit, mode="w+b")
        self._capture = TargetSink(self)
        self._receipt: StagedReceipt | None = None
        self._closed = False

    @property
    def sink(self) -> TargetSink:
        if self._closed or self._receipt is not None:
            raise ValueError("staging output is no longer writable")
        return self._capture

    def write(self, data: memoryview) -> int:
        if self._closed or self._receipt is not None:
            raise OSError("staging output has been sealed")
        return self._file.write(data)

    def flush(self) -> None:
        if self._closed:
            raise OSError("output spool is closed")
        self._file.flush()

    def seal(self) -> StagedReceipt:
        if self._closed:
            raise ValueError("output spool is closed")
        if self._receipt is None:
            self._capture.flush()
            self._receipt = StagedReceipt(self._capture.position, self._capture.digest)
            self._capture = None
        return self._receipt

    def copy_to(self, target: BinaryIO, *, block_size: int = 65536) -> StagedReceipt:
        if type(block_size) is not int or block_size < 1:
            raise ValueError("block size must be a positive integer")
        receipt = self._receipt
        if receipt is None or self._closed:
            raise ValueError("output spool is not sealed and readable")
        self._file.seek(0)
        sink = TargetSink(target)
        while data := self._file.read(block_size):
            sink.write(data)
        if (sink.position, sink.digest) != (receipt.size, receipt.sha256):
            raise OSError("staging data changed after seal")
        sink.flush()
        return receipt

    def verify(self, *, block_size: int = 65536) -> bool:
        if type(block_size) is not int or block_size < 1:
            raise ValueError("block size must be a positive integer")
        receipt = self._receipt
        if self._closed or receipt is None:
            raise ValueError("output spool is not sealed and readable")
        self._file.seek(0)
        digest = sha256()
        length = 0
        while data := self._file.read(block_size):
            digest.update(data)
            length += len(data)
        return (length, digest.hexdigest()) == (receipt.size, receipt.sha256)

    def close(self) -> None:
        if not self._closed:
            self._file.close()
            self._closed = True

    def __enter__(self) -> OutputSpool:
        if self._closed:
            raise ValueError("output spool has already closed")
        return self

    def __exit__(self, *_details) -> None:
        self.close()
