"""GlyphFerry's own narrow stateful encoding for controlled log fixtures."""

from __future__ import annotations

from enum import Enum
from types import MappingProxyType

from glyphferry.decoder.base import EventDecoder, malformed, scalar, shift


ESCAPE = 0x1B


class ShiftPlane(str, Enum):
    ASCII = "ascii"
    GREEK = "greek"


GREEK_ALPHABET = "αβγδεζηθικλμνξοπρστυφχψω"
GREEK_BYTES = MappingProxyType(dict(zip(range(0x41, 0x59), GREEK_ALPHABET)))
GREEK_CHARS = MappingProxyType({char: value for value, char in GREEK_BYTES.items()})
SELECTORS = MappingProxyType({ord("A"): ShiftPlane.ASCII, ord("G"): ShiftPlane.GREEK})
PLANE_CODES = MappingProxyType({plane: selector for selector, plane in SELECTORS.items()})


def shift_bytes(plane: ShiftPlane) -> bytes:
    return bytes((ESCAPE, PLANE_CODES[plane]))


class ShiftLogDecoder(EventDecoder):
    """ESC A / ESC G change plane, ESC ESC is a literal escape.

    Unassigned and non-ASCII payload bytes are malformed. A bad selector leaves
    the second byte available for ordinary decoding in the existing plane.
    ASCII newline, carriage return and tab retain meaning in both planes.
    """

    def __init__(self, start: int = 0) -> None:
        super().__init__(start)
        self.plane = ShiftPlane.ASCII

    def _match(self, buffer, cursor, final):
        value = buffer[cursor]
        if value == ESCAPE:
            if cursor + 1 == len(buffer):
                return malformed(1, "shiftlog-truncated-escape") if final else None
            selector = buffer[cursor + 1]
            if selector == ESCAPE:
                return scalar(2, chr(ESCAPE))
            selected = SELECTORS.get(selector)
            if selected is None:
                return malformed(1, "shiftlog-unknown-escape")
            self.plane = selected
            return shift(2)

        if value in (0x09, 0x0A, 0x0D):
            return scalar(1, chr(value))
        if self.plane is ShiftPlane.ASCII:
            if value <= 0x7F:
                return scalar(1, chr(value))
            return malformed(1, "shiftlog-invalid-ascii")
        selected = GREEK_BYTES.get(value)
        if selected is None:
            return malformed(1, "shiftlog-unassigned-greek")
        return scalar(1, selected)
