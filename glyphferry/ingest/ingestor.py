"""Streaming UTF-8 to ShiftLog ingestion with byte-exact recovery metadata.

The pipeline deliberately bypasses Unicode normalization and newline
translation: scalars pass through untouched, and the initial U+FEFF is an
ordinary character. Every malformed UTF-8 run and every unrepresentable scalar
becomes one recovery token per source byte, with a manifest entry recording the
original byte interval and the output interval its tokens occupy.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from hashlib import sha256

from glyphferry.decoder.shiftlog import ESCAPE, GREEK_CHARS, ShiftPlane, shift_bytes
from glyphferry.decoder.unicode import UTF8Decoder
from glyphferry.ingest.manifest import IngestManifest, RecoveryEntry, build_manifest
from glyphferry.ingest.tokens import encode_token
from glyphferry.spans.model import ByteRange, SourceEvent, SourceKind


# Bytes emitted without a plane change in either plane; everything else needs
# the ASCII plane. Recovery tokens are plane independent and emitted raw.
_CONTROLS = frozenset((0x09, 0x0A, 0x0D))


@dataclass(frozen=True, slots=True)
class IngestResult:
    target: bytes
    manifest: IngestManifest

    @property
    def shiftlog(self) -> bytes:
        return self.target


class _RecoveryShiftLogWriter:
    """Emit ShiftLog bytes plus ``ESC R hh ll`` recovery tokens.

    Tokens are written from whichever plane is active and do not change it,
    because the ShiftLog escape grammar treats their selector as an unknown
    escape and leaves the plane state alone.
    """

    def __init__(self) -> None:
        self._plane = ShiftPlane.ASCII
        self._buf = bytearray()
        self._target_hash = sha256()

    @property
    def position(self) -> int:
        return len(self._buf)

    @property
    def plane(self) -> ShiftPlane:
        return self._plane

    def _emit(self, raw: bytes) -> None:
        self._buf.extend(raw)
        self._target_hash.update(raw)

    def _select(self, plane: ShiftPlane) -> None:
        if plane is self._plane:
            return
        self._emit(shift_bytes(plane))
        self._plane = plane

    def write_scalar(self, char: str) -> None:
        code = ord(char)
        if code == ESCAPE:
            self._select(ShiftPlane.ASCII)
            self._emit(bytes((ESCAPE, ESCAPE)))
            return
        if code in _CONTROLS:
            self._emit(bytes((code,)))
            return
        if code <= 0x7F:
            self._select(ShiftPlane.ASCII)
            self._emit(bytes((code,)))
            return
        greek = GREEK_CHARS.get(char)
        if greek is None:
            raise ValueError("unrepresentable scalar")
        self._select(ShiftPlane.GREEK)
        self._emit(bytes((greek,)))

    def write_token(self, value: int) -> None:
        self._emit(encode_token(value))

    def close(self, *, restore_ascii: bool = True) -> None:
        if restore_ascii and self._plane is ShiftPlane.GREEK:
            self._emit(shift_bytes(ShiftPlane.ASCII))
            self._plane = ShiftPlane.ASCII

    def data(self) -> bytes:
        return bytes(self._buf)

    def digest(self) -> str:
        return self._target_hash.hexdigest()


class Ingestor:
    """Incremental ingestor; accepts arbitrary chunk boundaries.

    Malformed source runs and unrepresentable scalars are recorded rather than
    fatal, so ingestion always runs to completion. Set ``restore_ascii=False``
    to leave the stream in its final plane instead of emitting the closing
    ``ESC A``.
    """

    def __init__(self, *, restore_ascii: bool = True) -> None:
        if type(restore_ascii) is not bool:
            raise TypeError("restore_ascii must be bool")
        self._decoder = UTF8Decoder()
        self._writer = _RecoveryShiftLogWriter()
        self._restore_ascii = restore_ascii
        self._input_hash = sha256()
        self._input_size = 0
        self._entries: list[RecoveryEntry] = []
        self._closed = False

    def feed(self, data: bytes) -> None:
        if self._closed:
            raise ValueError("ingestor is closed")
        if not isinstance(data, bytes):
            raise TypeError("ingestor input must be bytes")
        self._input_hash.update(data)
        self._input_size += len(data)
        for event in self._decoder.feed(data):
            self._handle(event)

    def finish(self) -> IngestResult:
        if self._closed:
            raise ValueError("ingestor is closed")
        for event in self._decoder.finish():
            self._handle(event)
        self._writer.close(restore_ascii=self._restore_ascii)
        self._closed = True
        manifest = build_manifest(
            self._entries,
            input_bytes=self._input_size,
            target_bytes=self._writer.position,
            input_sha256=self._input_hash.hexdigest(),
            target_sha256=self._writer.digest(),
        )
        return IngestResult(self._writer.data(), manifest)

    def _handle(self, event: SourceEvent) -> None:
        if event.kind is SourceKind.SCALAR:
            try:
                self._writer.write_scalar(event.text)
            except ValueError:
                self._record(event, "shiftlog-unmappable")
            return
        if event.kind is SourceKind.MALFORMED:
            self._record(event, event.reason or "utf8-malformed")
            return
        raise AssertionError(f"unexpected source event kind {event.kind}")

    def _record(self, event: SourceEvent, reason: str) -> None:
        output_start = self._writer.position
        for value in event.raw:
            self._writer.write_token(value)
        output_end = self._writer.position
        self._entries.append(
            RecoveryEntry(
                event.extent,
                reason,
                tokens=len(event.raw),
                output=ByteRange(output_start, output_end),
            )
        )


def ingest(chunks: Iterable[bytes], *, restore_ascii: bool = True) -> IngestResult:
    """Convert arbitrary UTF-8 byte chunks into a reversible ShiftLog delivery."""
    ingestor = Ingestor(restore_ascii=restore_ascii)
    for chunk in chunks:
        ingestor.feed(chunk)
    return ingestor.finish()
