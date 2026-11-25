"""File-backed recovery of a session that uses replay pauses."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import BinaryIO
import os

from glyphferry.input.chunks import read_chunks
from glyphferry.session.container import ArchiveLimits
from glyphferry.session.engine import Progress
from glyphferry.session.journal import Pause, ReplayableSession, read_pause, write_pause
from glyphferry.session.ledger import Result
from glyphferry.session.wire import WireError
from glyphferry.spans.model import ByteRange


@dataclass(frozen=True, slots=True)
class PauseReceipt:
    path: Path
    source_seen: int
    target_committed: int
    sha256: str


@dataclass(frozen=True, slots=True)
class TargetPrefix:
    extent: ByteRange
    sha256: str
    virtual_size: int

    @property
    def has_dirty_tail(self) -> bool:
        return self.virtual_size > self.extent.end


class RecoveryError(OSError):
    def __init__(self, stage: str, cause: Exception) -> None:
        self.stage = stage
        self.cause = cause
        super().__init__(f"{stage}: {cause}")


def _hash_file(stream: BinaryIO) -> str:
    stream.seek(0)
    digest = sha256()
    for chunk in read_chunks(stream):
        digest.update(chunk.data)
    return digest.hexdigest()


def _make_receipt(path: Path, pause: Pause, digest: str) -> PauseReceipt:
    return PauseReceipt(path, len(pause.source_prefix), pause.target_committed, digest)


def publish_pause(
    path: Path,
    pause: Pause,
    *,
    limits: ArchiveLimits = ArchiveLimits(),
    replace: bool = False,
) -> PauseReceipt:
    """Durably write a complete pause before exposing its name."""
    path = Path(path)
    cleanup = None
    try:
        with NamedTemporaryFile(dir=path.parent, prefix=".glyphferry-pause-", delete=False) as temp:
            cleanup = Path(temp.name)
            write_pause(temp, pause, limits=limits)
            temp.flush()
            os.fsync(temp.fileno())
            digest = _hash_file(temp)
        if replace:
            os.replace(cleanup, path)
        else:
            os.link(cleanup, path)
    finally:
        if cleanup is not None:
            cleanup.unlink(missing_ok=True)
    return _make_receipt(path, pause, digest)


def load_recovery_pause(
    path: Path,
    *,
    expected: PauseReceipt | None = None,
    limits: ArchiveLimits = ArchiveLimits(),
) -> tuple[Pause, PauseReceipt]:
    path = Path(path)
    with path.open("rb") as stream:
        digest = _hash_file(stream)
        if expected is not None and digest != expected.sha256:
            raise WireError("pause file differs from its receipt")
        stream.seek(0)
        pause = read_pause(stream, limits=limits)
    receipt = _make_receipt(path, pause, digest)
    if expected is not None and (receipt.source_seen, receipt.target_committed) != (
        expected.source_seen, expected.target_committed
    ):
        raise WireError("pause coordinates differ from receipt")
    return pause, receipt


def inspect_target_prefix(
    stream: BinaryIO,
    pause: Pause,
    *,
    max_prefix: int = 128 << 20,
) -> tuple[TargetPrefix, bytes]:
    """Read the prefix claimed by the pause and identify any uncommitted tail."""
    if type(max_prefix) is not int or max_prefix < 0:
        raise ValueError("prefix limit must be nonnegative")
    position = pause.target_committed
    if position > max_prefix:
        raise WireError("claimed target prefix exceeds recovery limit")
    length = stream.seek(0, 2)
    if length < position:
        raise WireError("target ends before the claimed commitment")
    if stream.seek(0) != 0:
        raise OSError("failed to seek to the beginning of the target")
    data = bytearray()
    digest = sha256()
    for chunk in read_chunks(stream, exact_length=position):
        data.extend(chunk.data)
        digest.update(chunk.data)
    prefix = TargetPrefix(ByteRange(0, position), digest.hexdigest(), length)
    if prefix.sha256 != pause.target_digest:
        raise WireError("committed bytes differ from pause fingerprint")
    return prefix, bytes(data)


@dataclass(frozen=True, slots=True)
class RecoveryOptions:
    limits: ArchiveLimits = ArchiveLimits()
    max_target_prefix: int = 128 << 20

    def __post_init__(self) -> None:
        if type(self.max_target_prefix) is not int or self.max_target_prefix < 0:
            raise ValueError("prefix limit must be nonnegative")
        if not isinstance(self.limits, ArchiveLimits):
            raise TypeError("limits must be an ArchiveLimits instance")


class FileRecovery:
    """Own the append handle for a target resumed from a previous pause.

    Recovery demands that the visible target match the committed prefix exactly.
    The caller can open and inspect a dirty file separately before retrying.
    An exclusive writer is required for the lifetime of this handle.
    """

    def __init__(
        self,
        journal: Path,
        target: Path,
        *,
        expected: PauseReceipt | None = None,
        options: RecoveryOptions = RecoveryOptions(),
    ) -> None:
        try:
            pause, receipt = load_recovery_pause(journal, expected=expected, limits=options.limits)
        except (OSError, ValueError) as error:
            raise RecoveryError("journal", error) from error
        self.receipt = receipt
        self.options = options
        handle = None
        try:
            handle = Path(target).open("r+b")
            prefix, existing = inspect_target_prefix(handle, pause, max_prefix=options.max_target_prefix)
            if prefix.has_dirty_tail:
                raise WireError("target has bytes beyond committed delivery")
            self._session = ReplayableSession.resume(pause, target=handle, existing_target=existing)
        except (OSError, ValueError) as error:
            if handle is not None:
                handle.close()
            raise RecoveryError("target", error) from error
        self._target = handle
        self._closed = False

    def _active(self) -> None:
        if self._closed:
            raise OSError("recovery target is closed")

    @property
    def progress(self) -> Progress:
        return self._session.progress

    def feed(self, chunk: bytes) -> Progress:
        self._active()
        return self._session.feed(chunk)

    def pause_to(self, path: Path, *, replace: bool = False) -> PauseReceipt:
        self._active()
        pause = self._session.pause()
        self._target.flush()
        os.fsync(self._target.fileno())
        if self._target.tell() != pause.target_committed:
            raise WireError("recovered handle differs from pause target position")
        return publish_pause(path, pause, limits=self.options.limits, replace=replace)

    def finish(self) -> Result:
        self._active()
        result = self._session.finish()
        self._target.flush()
        os.fsync(self._target.fileno())
        return result

    def close(self) -> None:
        if not self._closed:
            self._target.close()
            self._closed = True

    def __enter__(self) -> FileRecovery:
        self._active()
        return self

    def __exit__(self, *_details) -> None:
        self.close()
