"""SHA-256 with a portable mid-stream state for cross-process handoffs.

The standard library cannot export a partially consumed hash, so a compact
handoff carries this small state instead of the bytes already hashed. The
implementation follows FIPS 180-4 and matches hashlib.sha256 exactly.
"""

from __future__ import annotations

from dataclasses import dataclass


_MASK = (1 << 32) - 1

_INITIAL = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)

_ROUND = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)


def _rotr(word: int, amount: int) -> int:
    return ((word >> amount) | (word << (32 - amount))) & _MASK


def _compress(words: tuple[int, ...], block: bytes) -> tuple[int, ...]:
    schedule = [int.from_bytes(block[index:index + 4], "big") for index in range(0, 64, 4)]
    for index in range(16, 64):
        word = schedule[index - 15]
        s0 = _rotr(word, 7) ^ _rotr(word, 18) ^ (word >> 3)
        word = schedule[index - 2]
        s1 = _rotr(word, 17) ^ _rotr(word, 19) ^ (word >> 10)
        schedule.append((schedule[index - 16] + s0 + schedule[index - 7] + s1) & _MASK)
    a, b, c, d, e, f, g, h = words
    for index in range(64):
        big_s1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        choice = (e & f) ^ (~e & g & _MASK)
        first = (h + big_s1 + choice + _ROUND[index] + schedule[index]) & _MASK
        big_s0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        majority = (a & b) ^ (a & c) ^ (b & c)
        second = (big_s0 + majority) & _MASK
        h, g, f, e, d, c, b, a = g, f, e, (d + first) & _MASK, c, b, a, (first + second) & _MASK
    return tuple((word + added) & _MASK for word, added in zip(words, (a, b, c, d, e, f, g, h)))


@dataclass(frozen=True, slots=True)
class Sha256State:
    """A portable SHA-256 mid-state: eight words, a byte count and a tail."""

    words: tuple[int, ...]
    length: int
    tail: bytes

    def __post_init__(self) -> None:
        if type(self.words) is not tuple or len(self.words) != 8 or any(
            type(word) is not int or not 0 <= word <= _MASK for word in self.words
        ):
            raise ValueError("hash state requires eight 32-bit words")
        if type(self.length) is not int or self.length < 0:
            raise ValueError("hash state length must be a nonnegative integer")
        if not isinstance(self.tail, bytes):
            raise TypeError("hash state tail must be bytes")
        if len(self.tail) != self.length % 64:
            raise ValueError("hash state tail disagrees with its length")

    def as_dict(self) -> dict:
        return {"words": list(self.words), "length": self.length, "tail": self.tail.hex()}

    @classmethod
    def from_dict(cls, value) -> Sha256State:
        if type(value) is not dict or set(value) != {"words", "length", "tail"}:
            raise ValueError("expected hash state with words, length and tail")
        words, length, tail = value["words"], value["length"], value["tail"]
        if type(tail) is not str:
            raise ValueError("hash state tail must be hexadecimal text")
        try:
            tail_bytes = bytes.fromhex(tail)
        except ValueError as error:
            raise ValueError("hash state tail must be hexadecimal text") from error
        if type(words) is not list:
            raise ValueError("hash state words must be a list")
        return cls(tuple(words), length, tail_bytes)


class PortableSha256:
    """A hashlib.sha256 workalike whose state can cross process boundaries."""

    def __init__(self, state: Sha256State | None = None) -> None:
        if state is None:
            self._words = _INITIAL
            self._length = 0
            self._tail = b""
        elif isinstance(state, Sha256State):
            self._words = state.words
            self._length = state.length
            self._tail = state.tail
        else:
            raise TypeError("expected a Sha256State")

    def update(self, data: bytes) -> None:
        if not isinstance(data, bytes):
            raise TypeError("hash input must be bytes")
        self._length += len(data)
        buffer = self._tail + data
        end = len(buffer) - len(buffer) % 64
        words = self._words
        for index in range(0, end, 64):
            words = _compress(words, buffer[index:index + 64])
        self._words = words
        self._tail = buffer[end:]

    def snapshot(self) -> Sha256State:
        return Sha256State(self._words, self._length, self._tail)

    def digest(self) -> bytes:
        padding = b"\x80" + b"\x00" * ((55 - self._length) % 64)
        padding += (self._length * 8).to_bytes(8, "big")
        words = self._words
        blocks = self._tail + padding
        for index in range(0, len(blocks), 64):
            words = _compress(words, blocks[index:index + 64])
        return b"".join(word.to_bytes(4, "big") for word in words)

    def hexdigest(self) -> str:
        return self.digest().hex()
