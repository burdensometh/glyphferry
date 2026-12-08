"""Portable prefix replay journals for pausing a source in a controlled host."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from typing import BinaryIO
from unicodedata import unidata_version

from glyphferry.encoder.sink import TargetSink
from glyphferry.session.config import SessionConfig
from glyphferry.session.container import ArchiveLimits, ArchiveSections, read_container, write_container
from glyphferry.session.engine import Progress, RunState, Session
from glyphferry.session.ledger import Result
from glyphferry.session.wire import (
    WireError, count, decode_json, digest, encode_json, object_fields, sequence, text,
)


@dataclass(frozen=True, slots=True)
class Pause:
    config: SessionConfig
    source_prefix: bytes
    chunks: tuple[int, ...]
    input_classified: int
    target_committed: int
    target_digest: str
    unicode_version: str = unidata_version

    def __post_init__(self) -> None:
        if not isinstance(self.config, SessionConfig):
            raise TypeError("pause config is invalid")
        if not isinstance(self.source_prefix, bytes):
            raise TypeError("pause requires a byte prefix")
        if any(type(size) is not int or size < 0 for size in self.chunks):
            raise ValueError("pause chunk sizes must be nonnegative")
        if sum(self.chunks) != len(self.source_prefix):
            raise ValueError("pause chunks do not cover source prefix")
        if not 0 <= count(self.input_classified) <= len(self.source_prefix):
            raise ValueError("pause classified offset outside source prefix")
        count(self.target_committed)
        digest(self.target_digest)
        text(self.unicode_version)


class _ReplayWriter:
    """Consume a known target prefix by fingerprint, then append to the caller's sink."""

    def __init__(self, limit: int, target: BinaryIO | None) -> None:
        self.limit = limit
        self.target = target
        self.cursor = 0
        self.hash = sha256()
        self.replaying = True

    def write(self, data: memoryview) -> int:
        if self.replaying:
            remaining = self.limit - self.cursor
            if len(data) > remaining:
                raise WireError("replay produced more target bytes than the pause declared")
            self.hash.update(data)
            self.cursor += len(data)
            return len(data)
        if self.target is None:
            return len(data)
        return self.target.write(data)

    def flush(self) -> None:
        if self.target is not None:
            self.target.flush()


class ReplayableSession:
    """Pause a captured stream and reconstruct its runtime state by replaying bytes."""

    def __init__(self, config: SessionConfig = SessionConfig(), *, target: BinaryIO | None = None):
        self._run = Session(config, sink=None if target is None else TargetSink(target))
        self._prefix = bytearray()
        self._chunks: list[int] = []

    @property
    def progress(self) -> Progress:
        return self._run.progress

    def feed(self, data: bytes) -> Progress:
        progress = self._run.feed(data)
        self._prefix.extend(data)
        self._chunks.append(len(data))
        return progress

    def finish(self) -> Result:
        return self._run.finish()

    def pause(self) -> Pause:
        if self._run.state is not RunState.ACTIVE:
            raise ValueError("only an active session can be paused")
        target_digest = self._run.committed_target_sha256
        return Pause(
            self._run.config, bytes(self._prefix), tuple(self._chunks),
            self.progress.input_classified, self.progress.output_committed, target_digest,
        )

    @classmethod
    def resume(
        cls,
        pause: Pause,
        *,
        target: BinaryIO | None = None,
        existing_target: bytes | None = None,
    ) -> ReplayableSession:
        if pause.unicode_version != unidata_version:
            raise WireError("pause requires the same Unicode data version")
        if target is not None:
            if existing_target is None:
                raise ValueError("resuming an external target requires its committed prefix")
            if len(existing_target) != pause.target_committed:
                raise WireError("external target has the wrong extent")
            if sha256(existing_target).hexdigest() != pause.target_digest:
                raise WireError("external target prefix does not match the pause digest")
        elif existing_target is not None:
            raise ValueError("existing target requires an append destination")

        writer = _ReplayWriter(pause.target_committed, target)
        session = cls(pause.config, target=writer)
        cursor = 0
        for width in pause.chunks:
            end = cursor + width
            session.feed(pause.source_prefix[cursor:end])
            cursor = end
        if session.progress.input_classified != pause.input_classified:
            raise WireError("replay classified a different source prefix")
        if writer.cursor != pause.target_committed or writer.hash.hexdigest() != pause.target_digest:
            raise WireError("replay produced a different target prefix")
        writer.replaying = False
        return session


def write_pause(
    stream: BinaryIO, pause: Pause, *, limits: ArchiveLimits = ArchiveLimits(),
) -> int:
    header = {
        "kind": "replay",
        "version": 1,
        "unicode": pause.unicode_version,
        "config": pause.config.as_dict(),
        "input_classified": pause.input_classified,
        "target_committed": pause.target_committed,
        "target_digest": pause.target_digest,
    }
    sections = ArchiveSections(
        encode_json(header), pause.source_prefix, b"", encode_json(list(pause.chunks)),
    )
    return write_container(stream, sections, limits)


def read_pause(stream: BinaryIO, *, limits: ArchiveLimits = ArchiveLimits()) -> Pause:
    return pause_from_sections(read_container(stream, limits))


def pause_from_sections(sections: ArchiveSections) -> Pause:
    keys = ("kind", "version", "unicode", "config", "input_classified",
            "target_committed", "target_digest")
    try:
        header = decode_json(sections.metadata)
        if type(header) is not dict or header.get("kind") != "replay":
            raise WireError("unsupported pause kind or version")
        if sections.target:
            raise WireError("pause container cannot carry a target payload")
        body = object_fields(header, keys)
        if count(body["version"]) != 1:
            raise WireError("unsupported pause kind or version")
        return Pause(
            SessionConfig.from_dict(body["config"]),
            sections.source,
            tuple(count(size) for size in sequence(decode_json(sections.trace))),
            count(body["input_classified"]),
            count(body["target_committed"]),
            digest(body["target_digest"]),
            text(body["unicode"]),
        )
    except WireError:
        raise
    except (TypeError, ValueError) as error:
        raise WireError(f"invalid replay journal: {error}") from error
