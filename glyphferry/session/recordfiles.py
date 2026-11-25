"""Publish and verify converted record packages as ordinary files."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import BinaryIO
import os

from glyphferry.input.chunks import read_chunks
from glyphferry.input.records import RecordLayout
from glyphferry.session.batch import BatchItem, transcode_records
from glyphferry.session.config import SessionConfig
from glyphferry.session.container import ArchiveLimits
from glyphferry.session.package import PackageLimits, PackageReader, write_package
from glyphferry.session.rollup import PackageAudit, audit_package


@dataclass(frozen=True, slots=True)
class PackageReceipt:
    path: Path
    size: int
    sha256: str
    records: int
    rejected: tuple[str, ...]
    target_bytes: int


@dataclass(frozen=True, slots=True)
class PackageOptions:
    block_size: int = 65536
    continue_on_error: bool = False
    replace: bool = False
    package: PackageLimits = PackageLimits()
    archives: ArchiveLimits = ArchiveLimits()

    def __post_init__(self) -> None:
        if type(self.block_size) is not int or self.block_size < 1:
            raise ValueError("block size must be a positive integer")
        if type(self.continue_on_error) is not bool or type(self.replace) is not bool:
            raise TypeError("package switches must be bool")
        if not isinstance(self.package, PackageLimits):
            raise TypeError("package must be a PackageLimits instance")
        if not isinstance(self.archives, ArchiveLimits):
            raise TypeError("archives must be an ArchiveLimits instance")


@dataclass(frozen=True, slots=True)
class CheckedPackage:
    receipt: PackageReceipt
    audit: PackageAudit


def _fingerprint(stream: BinaryIO) -> tuple[int, str]:
    stream.seek(0)
    width = 0
    digest = sha256()
    for chunk in read_chunks(stream):
        width = chunk.extent.end
        digest.update(chunk.data)
    return width, digest.hexdigest()


def _collect(
    source: BinaryIO, layout: RecordLayout, config: SessionConfig, options: PackageOptions,
) -> tuple[BatchItem, ...]:
    if len(layout.records) > options.package.records:
        raise ValueError("record count exceeds package limit")
    return tuple(transcode_records(
        source,
        layout,
        config,
        block_size=options.block_size,
        continue_on_error=options.continue_on_error,
    ))


def _receipt(
    path: Path,
    reader: PackageReader,
    width: int,
    digest: str,
) -> PackageReceipt:
    return PackageReceipt(
        path,
        width,
        digest,
        len(reader.entries),
        tuple(entry.record.name for entry in reader.entries if entry.failure is not None),
        reader.target_bytes,
    )


def publish_records(
    source: BinaryIO,
    layout: RecordLayout,
    path: Path,
    config: SessionConfig = SessionConfig(),
    options: PackageOptions = PackageOptions(),
) -> PackageReceipt:
    """Convert to a temporary pack, validate its index, then publish its name."""
    path = Path(path)
    items = _collect(source, layout, config, options)
    temp_path = None
    try:
        with NamedTemporaryFile(dir=path.parent, prefix=".glyphferry-batch-", delete=False) as temp:
            temp_path = Path(temp.name)
            width = write_package(
                temp, items, limits=options.package, archive_limits=options.archives
            )
            temp.flush()
            os.fsync(temp.fileno())
            reader = PackageReader(temp, limits=options.package, archive_limits=options.archives)
            actual, digest = _fingerprint(temp)
            if actual != width:
                raise OSError("package byte count differs from its physical length")
            receipt = _receipt(path, reader, width, digest)
        if options.replace:
            os.replace(temp_path, path)
        else:
            os.link(temp_path, path)
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)
    return receipt


def verify_records(
    path: Path,
    *,
    expected: PackageReceipt | None = None,
    options: PackageOptions = PackageOptions(),
    replay: bool = True,
) -> CheckedPackage:
    path = Path(path)
    with path.open("rb") as stream:
        width, digest = _fingerprint(stream)
        if expected is not None and (width, digest) != (expected.size, expected.sha256):
            raise OSError("package differs from its publication receipt")
        reader = PackageReader(stream, limits=options.package, archive_limits=options.archives)
        receipt = _receipt(path, reader, width, digest)
        if expected is not None and (
            receipt.records, receipt.rejected, receipt.target_bytes
        ) != (expected.records, expected.rejected, expected.target_bytes):
            raise OSError("package index differs from its publication receipt")
        return CheckedPackage(receipt, audit_package(reader, replay=replay))
