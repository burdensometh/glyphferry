"""UTF decoders with maximal valid prefix handling for malformed input."""

from glyphferry.decoder.base import EventDecoder, malformed, scalar


class UTF8Decoder(EventDecoder):
    @staticmethod
    def _lead(first: int) -> tuple[int, int, int]:
        if 0xC2 <= first <= 0xDF:
            return 2, 0x80, 0xBF
        if 0xE0 <= first <= 0xEF:
            return (
                3,
                0xA0 if first == 0xE0 else 0x80,
                0x9F if first == 0xED else 0xBF,
            )
        if 0xF0 <= first <= 0xF4:
            return (
                4,
                0x90 if first == 0xF0 else 0x80,
                0x8F if first == 0xF4 else 0xBF,
            )
        return 0, 0, 0

    def _match(self, buffer, cursor, final):
        first = buffer[cursor]
        if first < 0x80:
            return scalar(1, chr(first))
        width, lower, upper = self._lead(first)
        if not width:
            return malformed(1, "utf8-invalid-lead")

        available = min(width, len(buffer) - cursor)
        for index in range(1, available):
            value = buffer[cursor + index]
            low, high = (lower, upper) if index == 1 else (0x80, 0xBF)
            if not low <= value <= high:
                return malformed(index, "utf8-invalid-continuation")

        if available != width:
            return malformed(available, "utf8-truncated") if final else None
        char = buffer[cursor:cursor + width].decode("utf-8")
        return scalar(width, char)


class UTF16Decoder(EventDecoder):
    def __init__(self, endian: str, start: int = 0) -> None:
        super().__init__(start)
        if endian not in ("little", "big"):
            raise ValueError("invalid UTF-16 byte order")
        self.endian = endian

    def _word(self, buffer: bytes, cursor: int) -> int:
        return int.from_bytes(buffer[cursor:cursor + 2], self.endian)

    def _match(self, buffer, cursor, final):
        available = len(buffer) - cursor
        if available < 2:
            return malformed(available, "utf16-odd-byte") if final else None
        first = self._word(buffer, cursor)
        if 0xDC00 <= first <= 0xDFFF:
            return malformed(2, "utf16-unpaired-low")
        if not 0xD800 <= first <= 0xDBFF:
            return scalar(2, chr(first))
        if available < 4:
            return malformed(2, "utf16-unpaired-high") if final else None
        second = self._word(buffer, cursor + 2)
        if not 0xDC00 <= second <= 0xDFFF:
            return malformed(2, "utf16-unpaired-high")
        codepoint = 0x10000 + ((first - 0xD800) << 10) + second - 0xDC00
        return scalar(4, chr(codepoint))
