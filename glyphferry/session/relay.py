"""Transfer an already converted log using resumable, digested blocks.

The relay handles delivery coordinates. It does not replay normalization or
infer target encoding state from arbitrary prefixes.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from typing import BinaryIO, Iterable, Iterator

from glyphferry.encoder.sink import TargetSink
from glyphferry.input.chunks import read_chunks
from glyphferry.spans.model import ByteRange


class RelayError(ValueError):
    pass


def _digest(value: str) -> None:
    if not isinstance(value, str) or len(value) != 64 or any(
        char not in "0123456789abcdef" for char in value
    ):
        raise RelayError("invalid SHA-256 value")


@dataclass(frozen=True, slots=True)
class RelayManifest:
    stream_id: str
    length: int
    digest: str
    block_size: int = 65536

    def __post_init__(self) -> None:
        if not isinstance(self.stream_id, str) or not self.stream_id.strip():
            raise RelayError("empty stream identifier")
        if type(self.length) is not int or self.length < 0:
            raise RelayError("stream length must be nonnegative")
        if type(self.block_size) is not int or self.block_size < 1:
            raise RelayError("block size must be positive")
        _digest(self.digest)

    def valid_ack(self, position: int) -> bool:
        return type(position) is int and 0 <= position <= self.length and (
            position == self.length or position % self.block_size == 0
        )

    def block_at(self, position: int) -> ByteRange:
        if not self.valid_ack(position) or position == self.length:
            raise RelayError("position is not the beginning of a delivery block")
        return ByteRange(position, min(position + self.block_size, self.length))

    @property
    def blocks(self) -> int:
        return (self.length + self.block_size - 1) // self.block_size


@dataclass(frozen=True, slots=True)
class Block:
    stream_id: str
    extent: ByteRange
    data: bytes
    digest: str

    def __post_init__(self) -> None:
        if not isinstance(self.data, bytes) or not self.data:
            raise RelayError("block data must be nonempty bytes")
        if len(self.data) != len(self.extent):
            raise RelayError("block extent differs from its data length")
        _digest(self.digest)

    @classmethod
    def create(cls, stream_id: str, extent: ByteRange, data: bytes) -> Block:
        return cls(stream_id, extent, data, sha256(data).hexdigest())


@dataclass(frozen=True, slots=True)
class Ack:
    stream_id: str
    position: int
    prefix_sha256: str

    def __post_init__(self) -> None:
        if type(self.position) is not int or self.position < 0:
            raise RelayError("acknowledged position must be nonnegative")
        _digest(self.prefix_sha256)


@dataclass(frozen=True, slots=True)
class RelayProgress:
    committed: Ack
    accepted: int
    closed: bool
    failed: bool


class RelaySender:
    """Offer fixed target blocks from a caller-owned seekable binary file."""

    def __init__(self, source: BinaryIO, manifest: RelayManifest) -> None:
        self.source = source
        self.manifest = manifest
        if self.source.seek(0, 2) != manifest.length:
            raise RelayError("delivery source length differs from manifest")

    def _seek(self, position: int) -> None:
        if self.source.seek(position) != position:
            raise RelayError("delivery source seek moved to the wrong offset")

    def _hash_prefix(self, position: int):
        self._seek(0)
        digest = sha256()
        for part in read_chunks(self.source, block_size=65536, exact_length=position):
            digest.update(part.data)
        return digest

    def check(self) -> None:
        if self._hash_prefix(self.manifest.length).hexdigest() != self.manifest.digest:
            raise RelayError("delivery source digest differs from manifest")

    def _read(self, extent: ByteRange) -> bytes:
        self._seek(extent.start)
        return b"".join(
            chunk.data for chunk in read_chunks(
                self.source, block_size=min(65536, len(extent)), exact_length=len(extent)
            )
        )

    def validate_ack(self, acknowledgment: Ack) -> None:
        if acknowledgment.stream_id != self.manifest.stream_id:
            raise RelayError("acknowledgment belongs to a different delivery")
        if not self.manifest.valid_ack(acknowledgment.position):
            raise RelayError("acknowledgment is not on a delivery boundary")
        actual = self._hash_prefix(acknowledgment.position).hexdigest()
        if actual != acknowledgment.prefix_sha256:
            raise RelayError("acknowledged target prefix differs from delivery source")

    def blocks(self, acknowledgment: Ack | None = None) -> Iterator[Block]:
        if acknowledgment is None:
            position = 0
        else:
            self.validate_ack(acknowledgment)
            position = acknowledgment.position
        while position < self.manifest.length:
            extent = self.manifest.block_at(position)
            yield Block.create(self.manifest.stream_id, extent, self._read(extent))
            position = extent.end


class RelayReceiver:
    """Confirm an entire block only after the sink has accepted and flushed it."""

    def __init__(self, target: BinaryIO, manifest: RelayManifest) -> None:
        self.manifest = manifest
        self._sink = TargetSink(target)
        self._hash = sha256()
        self._position = 0
        self._closed = False
        self._failed = False

    @property
    def ack(self) -> Ack:
        return Ack(self.manifest.stream_id, self._position, self._hash.hexdigest())

    @property
    def progress(self) -> RelayProgress:
        return RelayProgress(self.ack, self._sink.position, self._closed, self._failed)

    def _active(self) -> None:
        if self._closed or self._failed:
            raise RelayError("receiver is closed or failed")

    def accept(self, block: Block) -> Ack:
        self._active()
        if block.stream_id != self.manifest.stream_id:
            raise RelayError("block belongs to a different delivery")
        if block.extent != self.manifest.block_at(self._position):
            raise RelayError("block does not continue at the next delivery boundary")
        if sha256(block.data).hexdigest() != block.digest:
            raise RelayError("block digest mismatch")
        if block.extent.end == self.manifest.length:
            expected = self._hash.copy()
            expected.update(block.data)
            if expected.hexdigest() != self.manifest.digest:
                raise RelayError("final block does not complete the expected payload")
        try:
            self._sink.write(block.data)
            self._sink.flush()
        except Exception:
            self._failed = True
            raise
        self._hash.update(block.data)
        self._position = block.extent.end
        return self.ack

    def finish(self) -> Ack:
        self._active()
        if self._position != self.manifest.length:
            raise RelayError("delivery has unconfirmed blocks")
        if self._hash.hexdigest() != self.manifest.digest:
            raise RelayError("delivery digest mismatch")
        self._closed = True
        return self.ack

    @classmethod
    def resume(
        cls,
        target: BinaryIO,
        manifest: RelayManifest,
        prefix: BinaryIO,
        committed: Ack,
    ) -> RelayReceiver:
        if committed.stream_id != manifest.stream_id or not manifest.valid_ack(committed.position):
            raise RelayError("invalid committed delivery position")
        instance = cls(target, manifest)
        for part in read_chunks(prefix, exact_length=committed.position):
            instance._hash.update(part.data)
        if prefix.read(1) != b"":
            raise RelayError("prefix has bytes beyond committed position")
        if instance._hash.hexdigest() != committed.prefix_sha256:
            raise RelayError("stored prefix hash differs from commitment")
        instance._sink = TargetSink(target, committed.position)
        instance._position = committed.position
        return instance


def deliver(receiver: RelayReceiver, blocks: Iterable[Block]) -> Ack:
    for block in blocks:
        receiver.accept(block)
    return receiver.finish()
