"""File-like integration for long-running log ingestion."""

from __future__ import annotations

from dataclasses import dataclass
from typing import BinaryIO, Callable

from glyphferry.encoder.sink import TargetSink
from glyphferry.input.chunks import read_chunks
from glyphferry.session.config import SessionConfig
from glyphferry.session.engine import Progress, Session
from glyphferry.session.ledger import Result


@dataclass(frozen=True, slots=True)
class StreamOptions:
    block_size: int = 65536
    exact_input_bytes: int | None = None
    keep_bytes: bool = False
    keep_events: bool = False

    def __post_init__(self) -> None:
        if type(self.block_size) is not int or self.block_size < 1:
            raise ValueError("block_size must be a positive integer")
        size = self.exact_input_bytes
        if size is not None and (type(size) is not int or size < 0):
            raise ValueError("exact_input_bytes must be nonnegative")
        if type(self.keep_bytes) is not bool or type(self.keep_events) is not bool:
            raise TypeError("capture switches must be bool")


class StreamFailure(RuntimeError):
    """Preserve the last externally meaningful coordinates after an I/O failure."""

    def __init__(self, progress: Progress, cause: Exception) -> None:
        self.progress = progress
        self.cause = cause
        message = (
            f"stream failed with {progress.input_seen} input bytes, "
            f"{progress.output_committed} committed output bytes and "
            f"{progress.target_accepted} accepted target bytes"
        )
        super().__init__(message)


def transcode_stream(
    source: BinaryIO,
    target: BinaryIO,
    config: SessionConfig = SessionConfig(),
    options: StreamOptions = StreamOptions(),
    *,
    observe: Callable[[Progress], None] | None = None,
) -> Result:
    """Convert from current file positions; the caller owns both handles."""
    sink = TargetSink(target)
    run = Session(config, sink=sink, keep_bytes=options.keep_bytes, keep_events=options.keep_events)
    try:
        for chunk in read_chunks(
            source, block_size=options.block_size, exact_length=options.exact_input_bytes
        ):
            progress = run.feed_chunk(chunk)
            if observe is not None:
                observe(progress)
        result = run.finish()
        if observe is not None:
            observe(run.progress)
        return result
    except Exception as error:
        raise StreamFailure(run.progress, error) from error
