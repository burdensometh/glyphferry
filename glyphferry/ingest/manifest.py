"""Recovery manifest wire format and provenance queries.

The manifest is the sidecar that makes the ShiftLog delivery reversible. It
records one entry per exceptional source run (malformed UTF-8 consumed prefixes
and individually unrepresentable scalars), each entry covering a contiguous
interval of the *original* byte stream. Everything not covered by an entry is
recovered by decoding the ShiftLog text itself, so the manifest never contains
a copy of the whole input.
"""

from __future__ import annotations

import json
import re
from bisect import bisect_left
from dataclasses import dataclass
from hashlib import sha256
from struct import Struct
from typing import BinaryIO, Iterable

from glyphferry.session.wire import WireError
from glyphferry.spans.model import ByteRange


MAGIC = b"GLYPHRCV\x01"
_HEADER = Struct(">Q32s")
_HEX = re.compile(r"[0-9a-f]*")


class ManifestError(WireError):
    """The recovery manifest is truncated, corrupted or internally inconsistent."""


@dataclass(frozen=True, slots=True)
class RecoveryEntry:
    """One exceptional run, located in original input coordinates."""

    extent: ByteRange
    reason: str
    tokens: int
    output: ByteRange

    def __post_init__(self) -> None:
        if not isinstance(self.extent, ByteRange) or not isinstance(self.output, ByteRange):
            raise TypeError("recovery entry requires byte ranges")
        if not self.extent or type(self.tokens) is not int or self.tokens < 1:
            raise ValueError("recovery entry must cover at least one tokenized byte")
        if len(self.extent) != self.tokens:
            raise ValueError("one recovery token is required per source byte")
        if len(self.output) != self.tokens * 4:
            raise ValueError("recovery output extent must cover exactly the token bytes")
        if not isinstance(self.reason, str) or not self.reason:
            raise ValueError("recovery entry requires a reason")


@dataclass(frozen=True, slots=True)
class IngestManifest:
    input_bytes: int
    target_bytes: int
    input_sha256: str
    target_sha256: str
    entries: tuple[RecoveryEntry, ...]

    def __post_init__(self) -> None:
        if type(self.input_bytes) is not int or self.input_bytes < 0:
            raise TypeError("input_bytes must be a nonnegative integer")
        if type(self.target_bytes) is not int or self.target_bytes < 0:
            raise TypeError("target_bytes must be a nonnegative integer")
        if not _is_digest(self.input_sha256) or not _is_digest(self.target_sha256):
            raise TypeError("manifest digests must be lowercase SHA-256 hex")
        self._validate_entries(tuple(self.entries))

    def _validate_entries(self, entries: tuple[RecoveryEntry, ...]) -> None:
        source_cursor = 0
        out_cursor = 0
        for index, entry in enumerate(entries):
            if entry.extent.start < source_cursor:
                raise ManifestError(
                    f"entry {index} source extent overlaps a previous entry: {entry.extent}"
                )
            if entry.output.start < out_cursor:
                raise ManifestError(
                    f"entry {index} output extent overlaps a previous entry: {entry.output}"
                )
            source_cursor = entry.extent.end
            out_cursor = entry.output.end
        if source_cursor > self.input_bytes:
            raise ManifestError("recovery entries extend past the declared input length")
        if out_cursor > self.target_bytes:
            raise ManifestError("recovery tokens extend past the declared target length")

    def recovered_ranges(self) -> tuple[ByteRange, ...]:
        """Original byte intervals that depend on manifest information."""
        return tuple(entry.extent for entry in self.entries)

    def entry_at_source(self, position: int) -> RecoveryEntry | None:
        if not 0 <= position < self.input_bytes:
            raise IndexError(position)
        starts = [entry.extent.start for entry in self.entries]
        index = bisect_left(starts, position)
        if index < len(self.entries) and self.entries[index].extent.start == position:
            return self.entries[index]
        candidate = self.entries[index - 1] if index else None
        if candidate is not None and position < candidate.extent.end:
            return candidate
        return None

    def entry_for_output(self, span: ByteRange) -> RecoveryEntry | None:
        if not ByteRange(0, self.target_bytes).contains(span):
            raise ValueError(f"{span} outside target extent [0, {self.target_bytes})")
        for entry in self.entries:
            if entry.output.overlaps(span):
                return entry
        return None

    def source_ranges_for_output(self, span: ByteRange) -> tuple[ByteRange, ...]:
        """Original byte ranges backing the recovery tokens inside an output span."""
        if not ByteRange(0, self.target_bytes).contains(span):
            raise ValueError(f"{span} outside target extent [0, {self.target_bytes})")
        return tuple(
            entry.extent for entry in self.entries if entry.output.overlaps(span)
        )

    def token_count(self) -> int:
        return sum(entry.tokens for entry in self.entries)


def _is_digest(value: str) -> bool:
    return isinstance(value, str) and len(value) == 64 and bool(_HEX.fullmatch(value))


def _count(value: object) -> int:
    if type(value) is not int or value < 0:
        raise ManifestError("expected a nonnegative integer")
    return value


def _pack_entry(entry: RecoveryEntry) -> dict:
    return {
        "source": [entry.extent.start, entry.extent.end],
        "reason": entry.reason,
        "tokens": entry.tokens,
        "output": [entry.output.start, entry.output.end],
    }


def _read_entry(value: object) -> RecoveryEntry:
    if type(value) is not dict or set(value) != {"source", "reason", "tokens", "output"}:
        raise ManifestError("each recovery entry needs source, reason, tokens and output")
    source = value["source"]
    output = value["output"]
    if type(source) is not list or len(source) != 2:
        raise ManifestError("source extent must be two coordinates")
    if type(output) is not list or len(output) != 2:
        raise ManifestError("output extent must be two coordinates")
    reason = value["reason"]
    if type(reason) is not str or not re.fullmatch(r"[a-z0-9-]+", reason):
        raise ManifestError("recovery reason must be a nonempty lowercase slug")
    tokens = value["tokens"]
    if type(tokens) is not int or tokens < 1:
        raise ManifestError("token count must be a positive integer")
    try:
        source_coords = (_count(source[0]), _count(source[1]))
        output_coords = (_count(output[0]), _count(output[1]))
    except IndexError:
        raise ManifestError("an extent requires two coordinates") from None
    return RecoveryEntry(
        ByteRange(*source_coords),
        reason,
        tokens,
        ByteRange(*output_coords),
    )


def _document(manifest: IngestManifest) -> bytes:
    payload = {
        "version": 1,
        "input_bytes": manifest.input_bytes,
        "target_bytes": manifest.target_bytes,
        "input_sha256": manifest.input_sha256,
        "target_sha256": manifest.target_sha256,
        "entries": [_pack_entry(entry) for entry in manifest.entries],
    }
    return json.dumps(
        payload, ensure_ascii=True, allow_nan=False, separators=(",", ":"), sort_keys=True
    ).encode("ascii")


def write_manifest(stream: BinaryIO, manifest: IngestManifest) -> int:
    body = _document(manifest)
    written = stream.write(MAGIC)
    written += stream.write(_HEADER.pack(len(body), sha256(body).digest()))
    written += stream.write(body)
    return written


def _read_exact(stream: BinaryIO, size: int, label: str) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        block = stream.read(size - len(chunks))
        if not isinstance(block, bytes):
            raise ManifestError(f"{label}: expected a blocking binary source")
        if not block:
            raise ManifestError(f"{label}: truncated recovery manifest")
        chunks.extend(block)
    return bytes(chunks)


def read_manifest(stream: BinaryIO) -> IngestManifest:
    if _read_exact(stream, len(MAGIC), "magic") != MAGIC:
        raise ManifestError("bad recovery manifest magic")
    size, expected_digest = _HEADER.unpack(_read_exact(stream, _HEADER.size, "header"))
    body = _read_exact(stream, size, "body")
    if sha256(body).digest() != expected_digest:
        raise ManifestError("recovery manifest digest mismatch")
    if stream.read(1) != b"":
        raise ManifestError("trailing data after recovery manifest")
    try:
        def unique(pairs):
            result = {}
            for key, item in pairs:
                if key in result:
                    raise ManifestError(f"duplicate key {key!r}")
                result[key] = item
            return result

        doc = json.loads(body.decode("ascii"), object_pairs_hook=unique)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ManifestError("recovery manifest is not valid JSON") from error
    keys = ("version", "input_bytes", "target_bytes", "input_sha256",
            "target_sha256", "entries")
    if type(doc) is not dict or set(doc) != set(keys):
        raise ManifestError("recovery manifest has unexpected fields")
    if type(doc["version"]) is not int or doc["version"] != 1:
        raise ManifestError("unsupported recovery manifest version")
    if type(doc["entries"]) is not list:
        raise ManifestError("entries must be an array")
    try:
        manifest = IngestManifest(
            _count(doc["input_bytes"]),
            _count(doc["target_bytes"]),
            doc["input_sha256"],
            doc["target_sha256"],
            tuple(_read_entry(item) for item in doc["entries"]),
        )
    except (TypeError, ValueError) as error:
        if isinstance(error, ManifestError):
            raise
        raise ManifestError(f"invalid recovery manifest: {error}") from error
    return manifest


def manifest_bytes(manifest: IngestManifest) -> bytes:
    from io import BytesIO

    buf = BytesIO()
    write_manifest(buf, manifest)
    return buf.getvalue()


def manifest_from_bytes(data: bytes) -> IngestManifest:
    from io import BytesIO

    if not isinstance(data, bytes):
        raise TypeError("manifest data must be bytes")
    return read_manifest(BytesIO(data))


def build_manifest(
    entries: Iterable[RecoveryEntry],
    *,
    input_bytes: int,
    target_bytes: int,
    input_sha256: str,
    target_sha256: str,
) -> IngestManifest:
    return IngestManifest(
        input_bytes, target_bytes, input_sha256, target_sha256, tuple(entries)
    )
