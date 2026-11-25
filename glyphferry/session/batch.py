"""Apply identical delivery rules to independently encoded log records."""

from __future__ import annotations

from dataclasses import dataclass, replace
from io import BytesIO
from typing import BinaryIO, Iterator

from glyphferry.input.records import Record, RecordLayout, RecordReadError, RecordReader
from glyphferry.session.archive import Archive, validate_structure
from glyphferry.session.config import SessionConfig
from glyphferry.session.engine import Session
from glyphferry.spans.model import ByteRange


@dataclass(frozen=True, slots=True)
class ConvertedRecord:
    record: Record
    archive: Archive

    def __post_init__(self) -> None:
        if len(self.record.extent) != self.archive.result.counters.input_bytes:
            raise ValueError("record and archive disagree on input extent")
        selected = self.record.encoding
        if selected is not None and selected is not self.archive.config.source.encoding:
            raise ValueError("record and archive disagree on declared encoding")
        digest = self.record.source_sha256
        if digest is not None and digest != self.archive.result.source_sha256:
            raise ValueError("record and archive disagree on input digest")

    def validate(self) -> None:
        validate_structure(self.archive)


@dataclass(frozen=True, slots=True)
class BatchItem:
    record: Record
    converted: ConvertedRecord | None
    error: Exception | None

    def __post_init__(self) -> None:
        if (self.converted is None) == (self.error is None):
            raise ValueError("a batch item must carry a result or an error")

    @property
    def ok(self) -> bool:
        return self.converted is not None


class BatchFailure(ValueError):
    def __init__(self, record: Record, cause: Exception) -> None:
        self.record = record
        self.cause = cause
        super().__init__(f"record {record.name!r} failed: {cause}")


def _config_for(record: Record, config: SessionConfig) -> SessionConfig:
    if record.encoding is None:
        return config
    return replace(config, source=replace(config.source, encoding=record.encoding))


def transcode_records(
    source: BinaryIO,
    layout: RecordLayout,
    config: SessionConfig = SessionConfig(),
    *,
    block_size: int = 65536,
    continue_on_error: bool = False,
) -> Iterator[BatchItem]:
    """Validate raw record size and digest before delivering a complete conversion."""
    reader = RecordReader(source, layout, block_size)
    while (record := reader.next_record()) is not None:
        failure = None
        try:
            local = _config_for(record, config)
            run = Session(local)
        except (ValueError, TypeError) as error:
            failure = error
        try:
            for chunk in reader.chunks(record):
                if failure is None:
                    try:
                        run.feed_chunk(chunk)
                    except (ValueError, UnicodeError) as error:
                        failure = error
        except RecordReadError as error:
            raise BatchFailure(record, error) from error
        if failure is None:
            try:
                archive = Archive(local, run.finish())
                item = ConvertedRecord(record, archive)
            except (ValueError, UnicodeError) as error:
                failure = error
        if failure is not None:
            if not continue_on_error:
                raise BatchFailure(record, failure) from failure
            yield BatchItem(record, None, failure)
        else:
            yield BatchItem(record, item, None)
    reader.finish()


def convert_payload(
    data: bytes, layout: RecordLayout, config: SessionConfig = SessionConfig(),
    *, block_size: int = 65536,
) -> tuple[ConvertedRecord, ...]:
    """Return a complete ordered batch only after seeing the declared end."""
    converted = []
    for item in transcode_records(BytesIO(data), layout, config, block_size=block_size):
        if item.converted is None:
            raise AssertionError("batch unexpectedly yielded a failed item")
        converted.append(item.converted)
    return tuple(converted)


@dataclass(frozen=True, slots=True)
class DeliveryEntry:
    record: ConvertedRecord
    target: ByteRange


def delivery_plan(batch: tuple[ConvertedRecord, ...]) -> tuple[DeliveryEntry, ...]:
    """Lay out independently usable target records in a concatenated byte file."""
    cursor = 0
    plan = []
    names = set()
    last_source_end = 0
    for item in batch:
        descriptor = item.record
        if descriptor.name in names or descriptor.extent.start < last_source_end:
            raise ValueError("batch repeats or misorders records")
        width = item.archive.result.counters.emitted_bytes
        extent = ByteRange(cursor, cursor + width)
        plan.append(DeliveryEntry(item, extent))
        cursor = extent.end
        names.add(descriptor.name)
        last_source_end = descriptor.extent.end
    return tuple(plan)
