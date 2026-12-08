"""Incremental parser for the binary segment wire carried by one log stream.

Every segment is self-delimiting::

    code   : 1 byte  encoding number (1=UTF-8, 2=UTF-16LE, 3=UTF-16BE,
                                     4=ShiftLog)
    length : 2 bytes unsigned big-endian payload length
    payload: ``length`` bytes decoded with the encoding selected by ``code``

All coordinates exposed by this module are zero-based half-open offsets in
the *original* framed stream, including the three header bytes. The parser only
frames: it never decodes payloads and never emits a frame whose header or
declared payload is still missing. Feeding the same bytes in any chunking
(including one byte at a time or cuts inside a header, length field or
payload) yields the same sequence of frames.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
from typing import Final, Iterator

from glyphferry.input.profile import Encoding
from glyphferry.spans.model import ByteRange

SEGMENT_HEADER_SIZE: Final = 3

SEGMENT_CODE_UTF8: Final = 1
SEGMENT_CODE_UTF16LE: Final = 2
SEGMENT_CODE_UTF16BE: Final = 3
SEGMENT_CODE_SHIFTLOG: Final = 4


class SegmentCode(IntEnum):
    """Wire encoding numbers declared by a segment header."""

    UTF8 = SEGMENT_CODE_UTF8
    UTF16LE = SEGMENT_CODE_UTF16LE
    UTF16BE = SEGMENT_CODE_UTF16BE
    SHIFTLOG = SEGMENT_CODE_SHIFTLOG


#: Wire code to the library encoding; unknown codes map to ``None``.
SEGMENT_ENCODINGS: Final[dict[int, Encoding]] = {
    SEGMENT_CODE_UTF8: Encoding.UTF8,
    SEGMENT_CODE_UTF16LE: Encoding.UTF16LE,
    SEGMENT_CODE_UTF16BE: Encoding.UTF16BE,
    SEGMENT_CODE_SHIFTLOG: Encoding.SHIFTLOG,
}

#: Reverse mapping so callers can build frames from an :class:`Encoding`.
SEGMENT_CODE_BY_ENCODING: Final[dict[Encoding, int]] = {
    encoding: code for code, encoding in SEGMENT_ENCODINGS.items()
}


def pack_segment(code: int | SegmentCode | Encoding, payload: bytes) -> bytes:
    """Build one complete wire segment from its code (or encoding) and payload."""
    if not isinstance(payload, bytes):
        raise TypeError("segment payload must be bytes")
    if isinstance(code, Encoding):
        code_value = SEGMENT_CODE_BY_ENCODING[code]
    else:
        code_value = int(code)
    if type(code_value) is not int or not 0 <= code_value <= 0xFF:
        raise ValueError("segment code must be a byte value")
    if len(payload) > 0xFFFF:
        raise ValueError("segment payload exceeds the 16-bit length field")
    return bytes((code_value,)) + len(payload).to_bytes(2, "big") + payload


@dataclass(frozen=True, slots=True)
class SegmentFrame:
    """A fully received segment: its complete header and every payload byte."""

    index: int
    code: int
    encoding: Encoding | None
    offset: int
    length: int
    header: bytes
    payload: bytes

    @property
    def header_range(self) -> ByteRange:
        """Coordinates of the three header bytes in the original stream."""
        return ByteRange(self.offset, self.offset + SEGMENT_HEADER_SIZE)

    @property
    def code_range(self) -> ByteRange:
        """Coordinates of the encoding-code byte."""
        return ByteRange(self.offset, self.offset + 1)

    @property
    def length_range(self) -> ByteRange:
        """Coordinates of the two big-endian length bytes."""
        return ByteRange(self.offset + 1, self.offset + SEGMENT_HEADER_SIZE)

    @property
    def payload_range(self) -> ByteRange:
        """Coordinates of the payload in the original stream."""
        return ByteRange(
            self.offset + SEGMENT_HEADER_SIZE,
            self.offset + SEGMENT_HEADER_SIZE + self.length,
        )

    @property
    def frame_range(self) -> ByteRange:
        """Coordinates covering the whole segment (header plus payload)."""
        return ByteRange(
            self.offset, self.offset + SEGMENT_HEADER_SIZE + self.length
        )


@dataclass(frozen=True, slots=True)
class TruncatedSegment:
    """The unconsumed tail at end of input that cannot complete a segment."""

    start: int
    data: bytes
    reason: str
    header_complete: bool
    code: int | None
    declared_length: int | None
    header_extent: ByteRange
    payload_extent: ByteRange

    @property
    def extent(self) -> ByteRange:
        return ByteRange(self.start, self.start + len(self.data))


class SegmentFramer:
    """Chunk-incremental parser producing only complete :class:`SegmentFrame`.

    The framer keeps the undecoded suffix and the absolute coordinate of its
    first byte. A frame is emitted only once the full declared payload has
    arrived; :meth:`finish` reports any leftover as a
    :class:`TruncatedSegment` instead of publishing it.
    """

    def __init__(self) -> None:
        self._buffer = b""
        self._base = 0
        self._index = 0
        self._finished = False

    @property
    def position(self) -> int:
        """Absolute coordinate of the next unconsumed byte."""
        return self._base + len(self._buffer)

    @property
    def frame_count(self) -> int:
        """Number of complete frames emitted so far."""
        return self._index

    def feed(self, data: bytes) -> Iterator[SegmentFrame]:
        """Append a caller chunk and yield every newly complete frame."""
        if self._finished:
            raise ValueError("segment framer is finished")
        if not isinstance(data, bytes):
            raise TypeError("segment input chunks must be bytes")
        self._buffer += data
        return self._drain()

    def _drain(self) -> Iterator[SegmentFrame]:
        while True:
            if len(self._buffer) < SEGMENT_HEADER_SIZE:
                return
            code = self._buffer[0]
            length = int.from_bytes(self._buffer[1:3], "big")
            total = SEGMENT_HEADER_SIZE + length
            if len(self._buffer) < total:
                # The header is known but the declared payload is incomplete.
                return
            header = bytes(self._buffer[:SEGMENT_HEADER_SIZE])
            payload = bytes(self._buffer[SEGMENT_HEADER_SIZE:total])
            frame = SegmentFrame(
                index=self._index,
                code=code,
                encoding=SEGMENT_ENCODINGS.get(code),
                offset=self._base,
                length=length,
                header=header,
                payload=payload,
            )
            self._index += 1
            self._base += total
            self._buffer = self._buffer[total:]
            yield frame

    def finish(self) -> TruncatedSegment | None:
        """Drain the framer and describe a final truncated segment, if any."""
        if self._finished:
            raise ValueError("segment framer is finished")
        self._finished = True
        if not self._buffer:
            return None
        leftover = bytes(self._buffer)
        start = self._base
        end = start + len(leftover)
        if len(leftover) < SEGMENT_HEADER_SIZE:
            truncated = TruncatedSegment(
                start=start,
                data=leftover,
                reason="segment-truncated-header",
                header_complete=False,
                code=None,
                declared_length=None,
                header_extent=ByteRange(start, end),
                payload_extent=ByteRange(end, end),
            )
        else:
            code = leftover[0]
            length = int.from_bytes(leftover[1:3], "big")
            truncated = TruncatedSegment(
                start=start,
                data=leftover,
                reason="segment-truncated-payload",
                header_complete=True,
                code=code,
                declared_length=length,
                header_extent=ByteRange(start, start + SEGMENT_HEADER_SIZE),
                payload_extent=ByteRange(start + SEGMENT_HEADER_SIZE, end),
            )
        self._base = end
        self._buffer = b""
        return truncated
