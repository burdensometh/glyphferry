"""Recovery tokens embedded in the ShiftLog stream.

A token occupies four bytes: ``ESC 'R' hi lo`` where ``hi`` and ``lo`` are
uppercase ASCII hex digits carrying one source byte. The ``ESC R`` selector is
not a ShiftLog plane selector (only ``ESC A`` and ``ESC G`` are), so a
conformant ShiftLog reader reports it as an unknown escape rather than
confusing it with text. Ordinary log text can look exactly like a token only by
starting with the same four bytes; the manifest disambiguates, and the recovery
parser treats the stream as plain ShiftLog everywhere a token is not recorded.
"""

from __future__ import annotations

from glyphferry.decoder.shiftlog import ESCAPE


TOKEN_SELECTOR = ord("R")
_HEX = "0123456789ABCDEF"
TOKEN_BYTES = 4


def encode_token(value: int) -> bytes:
    if type(value) is not int or not 0 <= value <= 0xFF:
        raise ValueError("recovery token carries one byte value 0..255")
    return bytes((ESCAPE, TOKEN_SELECTOR, ord(_HEX[value >> 4]), ord(_HEX[value & 0x0F])))


def is_token(data: bytes | bytearray | memoryview, cursor: int = 0) -> bool:
    if cursor + TOKEN_BYTES > len(data):
        return False
    return (
        data[cursor] == ESCAPE
        and data[cursor + 1] == TOKEN_SELECTOR
        and _is_hex(int(data[cursor + 2]))
        and _is_hex(int(data[cursor + 3]))
    )


def token_hex_value(data: bytes | bytearray | memoryview, cursor: int = 0) -> int:
    if not is_token(data, cursor):
        raise ValueError("not a recovery token")
    return (_digit(data[cursor + 2]) << 4) | _digit(data[cursor + 3])


def _is_hex(value: int) -> bool:
    return 0x30 <= value <= 0x39 or 0x41 <= value <= 0x46


def _digit(value: int) -> int:
    if 0x30 <= value <= 0x39:
        return value - 0x30
    return value - 0x41 + 10
