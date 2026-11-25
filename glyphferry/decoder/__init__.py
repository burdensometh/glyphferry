"""Public decoding entry points."""

from collections.abc import Iterable, Iterator

from glyphferry.decoder.base import EventDecoder
from glyphferry.decoder.shiftlog import ShiftLogDecoder
from glyphferry.decoder.unicode import UTF8Decoder, UTF16Decoder
from glyphferry.input.profile import Encoding
from glyphferry.spans.model import SourceEvent


def decoder_for(encoding: Encoding, start: int = 0) -> EventDecoder:
    if encoding is Encoding.UTF8:
        return UTF8Decoder(start)
    if encoding is Encoding.UTF16LE:
        return UTF16Decoder("little", start)
    if encoding is Encoding.UTF16BE:
        return UTF16Decoder("big", start)
    if encoding is Encoding.SHIFTLOG:
        return ShiftLogDecoder(start)
    raise ValueError(f"unsupported input encoding {encoding!r}")


def decode_chunks(
    chunks: Iterable[bytes],
    encoding: Encoding,
    *,
    start: int = 0,
) -> Iterator[SourceEvent]:
    decoder = decoder_for(encoding, start)
    for chunk in chunks:
        yield from decoder.feed(chunk)
    yield from decoder.finish()
