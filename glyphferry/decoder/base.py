"""Incremental event decoders keep logical position independent of caller cuts."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterator

from glyphferry.spans.model import ByteRange, SourceEvent, SourceKind


class EventDecoder(ABC):
    def __init__(self, start: int = 0) -> None:
        ByteRange(start, start)
        self.offset = start
        self.pending = b""
        self.closed = False

    def feed(self, data: bytes) -> Iterator[SourceEvent]:
        if self.closed:
            raise ValueError("decoder is closed")
        if not isinstance(data, bytes):
            raise TypeError("decoder input must be bytes")
        return self._walk(data, final=False)

    def finish(self) -> Iterator[SourceEvent]:
        if self.closed:
            raise ValueError("decoder is closed")
        return self._walk(b"", final=True)

    def _walk(self, data: bytes, *, final: bool) -> Iterator[SourceEvent]:
        if self.closed:
            raise ValueError("decoder is closed")
        buffer = self.pending + data
        self.pending = b""
        cursor = 0
        while cursor < len(buffer):
            matched = self._match(buffer, cursor, final)
            if matched is None:
                self.pending = buffer[cursor:]
                break
            length, kind, char, reason = matched
            end = cursor + length
            extent = ByteRange(self.offset, self.offset + length)
            self.offset = extent.end
            event = SourceEvent(extent, kind, buffer[cursor:end], char, reason)
            cursor = end
            yield event
        if final:
            if self.pending:
                raise AssertionError("decoder retained bytes after finalization")
            self.closed = True

    @abstractmethod
    def _match(
        self,
        buffer: bytes,
        cursor: int,
        final: bool,
    ) -> tuple[int, SourceKind, str, str] | None:
        raise NotImplementedError


def scalar(length: int, char: str) -> tuple[int, SourceKind, str, str]:
    return length, SourceKind.SCALAR, char, ""


def malformed(length: int, reason: str) -> tuple[int, SourceKind, str, str]:
    return length, SourceKind.MALFORMED, "", reason


def shift(length: int) -> tuple[int, SourceKind, str, str]:
    return length, SourceKind.SHIFT, "", ""
