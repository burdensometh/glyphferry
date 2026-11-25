"""Stage stream conversion before making a target file visible."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import BinaryIO, Callable
import os

from glyphferry.encoder.spool import OutputSpool, StagedReceipt
from glyphferry.input.chunks import read_chunks
from glyphferry.session.config import SessionConfig
from glyphferry.session.engine import Progress, Session
from glyphferry.session.ledger import Result
from glyphferry.session.stream import StreamFailure, StreamOptions


@dataclass(frozen=True, slots=True)
class Publication:
    path: Path
    bytes_written: int
    sha256: str
    result: Result


@dataclass(frozen=True, slots=True)
class PublicationOptions:
    stream: StreamOptions = StreamOptions()
    memory_limit: int = 1 << 20
    replace: bool = False
    expected_target_sha256: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.stream, StreamOptions):
            raise TypeError("stream must be a StreamOptions instance")
        if type(self.memory_limit) is not int or self.memory_limit < 1:
            raise ValueError("memory limit must be positive")
        if type(self.replace) is not bool:
            raise TypeError("replace must be a bool")
        value = self.expected_target_sha256
        if value is not None:
            if not isinstance(value, str) or len(value) != 64 or any(
                char not in "0123456789abcdef" for char in value
            ):
                raise ValueError("expected target hash must be a lowercase SHA-256")


class OutputMismatch(ValueError):
    def __init__(self, expected: str, actual: str) -> None:
        self.expected = expected
        self.actual = actual
        super().__init__(f"target digest {actual} differs from expected {expected}")


def _stage(
    source: BinaryIO,
    spool: OutputSpool,
    config: SessionConfig,
    options: StreamOptions,
    observe: Callable[[Progress], None] | None,
) -> tuple[Result, StagedReceipt]:
    run = Session(
        config, sink=spool.sink, keep_bytes=options.keep_bytes, keep_events=options.keep_events,
    )
    try:
        for chunk in read_chunks(
            source, block_size=options.block_size, exact_length=options.exact_input_bytes
        ):
            state = run.feed_chunk(chunk)
            if observe is not None:
                observe(state)
        result = run.finish()
        if observe is not None:
            observe(run.progress)
        receipt = spool.seal()
    except Exception as error:
        raise StreamFailure(run.progress, error) from error
    if (receipt.size, receipt.sha256) != (result.counters.emitted_bytes, result.target_sha256):
        raise OSError("staged target receipt differs from conversion result")
    return result, receipt


def _publish_spool(
    spool: OutputSpool, path: Path, receipt: StagedReceipt, *, replace: bool,
) -> None:
    cleanup = None
    try:
        with NamedTemporaryFile(dir=path.parent, prefix=".glyphferry-target-", delete=False) as temp:
            cleanup = Path(temp.name)
            if spool.copy_to(temp) != receipt:
                raise OSError("pending publication receipt changed")
            os.fsync(temp.fileno())
        if replace:
            os.replace(cleanup, path)
        else:
            os.link(cleanup, path)
    finally:
        if cleanup is not None:
            cleanup.unlink(missing_ok=True)


def publish_target(
    source: BinaryIO,
    path: Path,
    config: SessionConfig = SessionConfig(),
    options: PublicationOptions = PublicationOptions(),
    *,
    observe: Callable[[Progress], None] | None = None,
) -> Publication:
    """Write a complete conversion using a temporary file on the target volume."""
    path = Path(path)
    with OutputSpool(memory_limit=options.memory_limit) as spool:
        result, receipt = _stage(source, spool, config, options.stream, observe)
        expected = options.expected_target_sha256
        if expected is not None and receipt.sha256 != expected:
            raise OutputMismatch(expected, receipt.sha256)
        _publish_spool(spool, path, receipt, replace=options.replace)
    return Publication(path, receipt.size, receipt.sha256, result)


def verify_publication(publication: Publication, *, block_size: int = 65536) -> StagedReceipt:
    digest = sha256()
    width = 0
    with publication.path.open("rb") as stream:
        for chunk in read_chunks(stream, block_size=block_size):
            width = chunk.extent.end
            digest.update(chunk.data)
    actual = StagedReceipt(width, digest.hexdigest())
    if actual.size != publication.bytes_written:
        raise OSError("published target file has changed size")
    if actual.sha256 != publication.sha256:
        raise OutputMismatch(publication.sha256, actual.sha256)
    return actual
