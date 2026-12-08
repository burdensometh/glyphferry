"""Rebuild the original UTF-8 input bytes from a ShiftLog delivery and manifest.

Recovery is a streaming tokenizer over the ShiftLog grammar. A four-byte
recovery token is honored only where the manifest expects one; any other escape
sequence is decoded as ordinary ShiftLog. That keeps ordinary text that happens
to look like a token byte-for-byte faithful. Input may arrive in chunks of any
size, including cuts inside an escape or a token: incomplete tails are retained
until more bytes or finalization arrive.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from typing import BinaryIO

from glyphferry.decoder.shiftlog import ESCAPE, GREEK_BYTES, SELECTORS, ShiftPlane
from glyphferry.ingest.manifest import IngestManifest, RecoveryEntry
from glyphferry.ingest.tokens import (
    TOKEN_BYTES, TOKEN_SELECTOR, is_token, token_hex_value,
)
from glyphferry.spans.model import ByteRange


class RecoveryError(ValueError):
    """The delivery cannot be restored: truncation, corruption or mismatch."""


@dataclass(frozen=True, slots=True)
class RecoveryIndex:
    """Provenance view over the manifest, in both coordinate systems."""

    manifest: IngestManifest

    def recovered_source_ranges(self) -> tuple[ByteRange, ...]:
        return self.manifest.recovered_ranges()

    def source_range_for_output(self, span: ByteRange) -> tuple[ByteRange, ...]:
        return self.manifest.source_ranges_for_output(span)

    def entry_at_source(self, position: int) -> RecoveryEntry | None:
        return self.manifest.entry_at_source(position)


class _StreamTokenizer:
    """Incrementally split ShiftLog bytes into recovered text and token atoms.

    Yields ``("token", byte, output_extent)`` for manifest-owned tokens, or
    ``("text", original_bytes, output_extent)`` where ``original_bytes`` are the
    UTF-8 bytes the ShiftLog atom represents. Plane shifts produce no output
    bytes, only a zero-length text event carrying their extent. The running
    plane state lives here so partial input never loses grammar context.
    """

    def __init__(self) -> None:
        self.plane = ShiftPlane.ASCII
        self.pending = b""
        self.position = 0

    def feed(self, data: bytes, final: bool):
        buffer = self.pending + data
        self.pending = b""
        cursor = 0
        while cursor < len(buffer):
            value = buffer[cursor]
            if value != ESCAPE:
                start = self.position
                cursor += 1
                self.position += 1
                yield "text", self._payload(value), ByteRange(start, self.position)
                continue

            start = self.position
            tail = len(buffer) - cursor
            if tail >= TOKEN_BYTES and is_token(buffer, cursor):
                cursor += TOKEN_BYTES
                self.position += TOKEN_BYTES
                yield "token", token_hex_value(buffer, cursor - TOKEN_BYTES), ByteRange(
                    start, self.position
                )
                continue
            if tail >= 2:
                selector = buffer[cursor + 1]
                if selector == ESCAPE:
                    cursor += 2
                    self.position += 2
                    yield "text", bytes((ESCAPE,)), ByteRange(start, self.position)
                    continue
                selected = SELECTORS.get(selector)
                if selected is not None:
                    self.plane = selected
                    cursor += 2
                    self.position += 2
                    yield "text", b"", ByteRange(start, self.position)
                    continue
                if selector == TOKEN_SELECTOR and tail < TOKEN_BYTES:
                    # The start of an ESC R token whose hex digits have not all
                    # arrived yet; future input can still complete it.
                    if not final:
                        self.pending = buffer[cursor:]
                        return
                    raise RecoveryError(
                        f"truncated recovery token at output offset {start}"
                    )
                # A complete but unrecognized selector is corruption now, no
                # matter what later blocks contain: reject immediately instead
                # of re-buffering an unbounded suffix on every feed.
                raise RecoveryError(
                    f"unknown ShiftLog escape selector 0x{selector:02x} at {start}"
                )
            # A lone ESC can only be resolved by future input.
            if not final:
                self.pending = buffer[cursor:]
                return
            raise RecoveryError(
                f"dangling escape byte at output offset {start}"
            )

        if final and self.pending:
            raise RecoveryError("retained bytes remain after finalization")

    def _payload(self, value: int) -> bytes:
        if value in (0x09, 0x0A, 0x0D):
            return bytes((value,))
        if self.plane is ShiftPlane.ASCII:
            if value > 0x7F:
                raise RecoveryError(f"non-ASCII byte 0x{value:02x} in ASCII plane")
            return bytes((value,))
        char = GREEK_BYTES.get(value)
        if char is None:
            raise RecoveryError(f"unassigned Greek plane byte 0x{value:02x}")
        return char.encode("utf-8")


def _consume_entry(
    entry: RecoveryEntry,
    token_values: list[int],
    token_extents: list[ByteRange],
) -> bytes:
    if len(token_values) != entry.tokens:
        raise RecoveryError(
            f"{entry.reason} entry {entry.extent} expected {entry.tokens} tokens, "
            f"found {len(token_values)}"
        )
    for index, extent in enumerate(token_extents):
        expected = ByteRange(
            entry.output.start + index * TOKEN_BYTES,
            entry.output.start + (index + 1) * TOKEN_BYTES,
        )
        if extent != expected:
            raise RecoveryError(
                f"token {index} for {entry.extent} landed at {extent}, expected {expected}"
            )
    return bytes(token_values)


def _validate_token_placement(
    extent: ByteRange, entry: RecoveryEntry | None, pending: list[int]
) -> None:
    if entry is None or not entry.output.contains(extent):
        raise RecoveryError(f"token at {extent} has no matching manifest entry")
    if not pending and extent.start != entry.output.start:
        raise RecoveryError(
            f"entry covering {entry.extent} begins at {entry.output.start}, "
            f"first token found at {extent}"
        )


def verify_delivery(target: bytes, manifest: IngestManifest) -> None:
    """Validate the target/manifest pair without reconstructing the input.

    Checks the target digest, every manifest output interval actually contains
    recovery tokens at exactly the recorded offsets, and no token-shaped text
    outside those intervals is silently treated as recovery data. Raises
    :class:`RecoveryError` on any inconsistency.
    """
    if not isinstance(target, bytes):
        raise TypeError("target must be bytes")
    if not isinstance(manifest, IngestManifest):
        raise TypeError("manifest must be an IngestManifest")
    if len(target) != manifest.target_bytes:
        raise RecoveryError(
            f"target is {len(target)} bytes, manifest records {manifest.target_bytes}"
        )
    if sha256(target).hexdigest() != manifest.target_sha256:
        raise RecoveryError("target digest does not match the manifest")

    recorded: list[ByteRange] = []
    for entry in manifest.entries:
        recorded.extend(
            ByteRange(
                entry.output.start + index * TOKEN_BYTES,
                entry.output.start + (index + 1) * TOKEN_BYTES,
            )
            for index in range(entry.tokens)
        )

    tokenizer = _StreamTokenizer()
    observed = [extent for kind, _payload, extent in tokenizer.feed(target, final=True)
                if kind == "token"]
    if observed != recorded:
        raise RecoveryError(
            "manifest token intervals do not match the tokens found in the target"
        )
    for extent in observed:
        if not is_token(target, extent.start):
            raise RecoveryError(f"recorded interval {extent} is not a recovery token")


def _restore(
    target_iter,
    manifest: IngestManifest,
    *,
    emit,
) -> None:
    tokenizer = _StreamTokenizer()
    entries = list(manifest.entries)
    entry_index = 0
    pending_values: list[int] = []
    pending_extents: list[ByteRange] = []
    entry = entries[0] if entries else None

    for kind, payload, extent in target_iter(tokenizer):
        if kind == "token":
            _validate_token_placement(extent, entry, pending_values)
            pending_values.append(payload)
            pending_extents.append(extent)
            if extent.end == entry.output.end:
                emit(_consume_entry(entry, pending_values, pending_extents))
                pending_values, pending_extents = [], []
                entry_index += 1
                entry = entries[entry_index] if entry_index < len(entries) else None
        elif payload:
            emit(payload)

    if entry is not None or pending_values:
        raise RecoveryError("delivery ended before all manifest entries were recovered")
    if tokenizer.position != manifest.target_bytes:
        raise RecoveryError(
            f"consumed {tokenizer.position} target bytes, manifest records "
            f"{manifest.target_bytes}"
        )


def restore_bytes(target: bytes, manifest: IngestManifest) -> bytes:
    """Restore the complete original input from an in-memory delivery."""
    if not isinstance(target, bytes):
        raise TypeError("target must be bytes")
    if not isinstance(manifest, IngestManifest):
        raise TypeError("manifest must be an IngestManifest")
    if len(target) != manifest.target_bytes:
        raise RecoveryError(
            f"target is {len(target)} bytes, manifest records {manifest.target_bytes}"
        )
    if sha256(target).hexdigest() != manifest.target_sha256:
        raise RecoveryError("target digest does not match the manifest")

    pieces: list[bytes] = []
    _restore(
        lambda tokenizer: tokenizer.feed(target, final=True),
        manifest,
        emit=pieces.append,
    )
    result = b"".join(pieces)
    if len(result) != manifest.input_bytes:
        raise RecoveryError(
            f"recovered {len(result)} input bytes, manifest records {manifest.input_bytes}"
        )
    if sha256(result).hexdigest() != manifest.input_sha256:
        raise RecoveryError("recovered input digest does not match the manifest")
    return result


def restore_stream(
    source: BinaryIO,
    output: BinaryIO,
    manifest: IngestManifest,
    *,
    block_size: int = 65536,
) -> str:
    """Restore from a blocking ShiftLog handle into a blocking output handle.

    Supports arbitrary caller chunking; at most one incomplete escape/token is
    buffered. Returns the verified input SHA-256 digest on success.
    """
    if type(block_size) is not int or block_size < 1:
        raise ValueError("block_size must be a positive integer")

    digest = sha256()
    target_digest = sha256()
    target_seen = 0
    written = 0

    def emit(data: bytes) -> None:
        nonlocal written
        view = memoryview(data)
        cursor = 0
        while cursor < len(view):
            count = output.write(view[cursor:])
            if type(count) is not int or not 0 < count <= len(view) - cursor:
                raise OSError(f"invalid output write count {count!r}")
            cursor += count
        digest.update(data)
        written += len(data)

    def atoms(tokenizer: "_StreamTokenizer"):
        nonlocal target_seen
        while True:
            block = source.read(block_size)
            if not isinstance(block, bytes):
                raise TypeError("source must be a blocking binary stream")
            target_digest.update(block)
            target_seen += len(block)
            final = not block
            yield from tokenizer.feed(block, final=final)
            if final:
                return

    _restore(atoms, manifest, emit=emit)

    if target_seen != manifest.target_bytes:
        raise RecoveryError(
            f"consumed {target_seen} target bytes, manifest records "
            f"{manifest.target_bytes}"
        )
    if target_digest.hexdigest() != manifest.target_sha256:
        raise RecoveryError("target digest does not match the manifest")
    if written != manifest.input_bytes:
        raise RecoveryError(
            f"wrote {written} input bytes, manifest records {manifest.input_bytes}"
        )
    actual = digest.hexdigest()
    if actual != manifest.input_sha256:
        raise RecoveryError("recovered input digest does not match the manifest")
    try:
        output.flush()
    except Exception as error:
        raise RecoveryError(f"output flush failed: {error}") from error
    return actual
