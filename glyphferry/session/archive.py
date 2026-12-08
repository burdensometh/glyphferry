"""Publish and load a frozen source/target pair with its physical evidence."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any, BinaryIO
from unicodedata import unidata_version
import os

from glyphferry.session.config import MalformedPolicy, SessionConfig
from glyphferry.session.container import (
    ArchiveLimits, ArchiveSections, read_container, write_container,
)
from glyphferry.session.ledger import Result
from glyphferry.session.wire import (
    WireError, count, decode_json, digest, encode_json, object_fields,
    pack_counters, pack_decision, pack_diagnostic, pack_output, pack_source,
    read_counters, read_decision, read_diagnostic, read_output, read_source, sequence, text,
)
from glyphferry.encoder.inspection import TargetLayout
from glyphferry.encoder.profile import UnmappablePolicy
from glyphferry.spans.index import SpanIndex
from glyphferry.spans.model import OutputKind, SourceKind
from glyphferry.spans.validation import validate_decision, validate_diagnostics


@dataclass(frozen=True, slots=True)
class Archive:
    config: SessionConfig
    result: Result
    unicode_version: str = unidata_version

    def index(self) -> SpanIndex:
        return self.result.trace()

    def correction_delta(
        self,
        start: int,
        end: int,
        replacement: bytes,
        *,
        reason: str = "",
    ):
        """Build a source interval correction delta bound to this archive."""
        from glyphferry.session.correction import build_correction

        return build_correction(self, start, end, replacement, reason=reason)

    def correct(
        self,
        start: int,
        end: int,
        replacement: bytes,
        *,
        reason: str = "",
    ) -> "Archive":
        """Build and install a source correction, returning the corrected archive."""
        from glyphferry.session.correction import correct_archive

        return correct_archive(self, start, end, replacement, reason=reason)


def _bytes(data: bytes | None, label: str) -> bytes:
    if not isinstance(data, bytes):
        raise WireError(f"{label} byte capture is required")
    return data


def validate_structure(archive: Archive) -> None:
    """Check physical evidence against both byte partitions, without replay."""
    run = archive.result
    source = _bytes(run.source, "source")
    target = _bytes(run.target, "target")
    index = archive.index()
    counters = run.counters
    if run.diagnostics is None:
        raise WireError("diagnostic capture is required")
    if sha256(source).hexdigest() != run.source_sha256:
        raise WireError("source digest disagrees with capture")
    if sha256(target).hexdigest() != run.target_sha256:
        raise WireError("target digest disagrees with capture")
    if (len(source), len(target)) != (counters.input_bytes, counters.emitted_bytes):
        raise WireError("counter lengths disagree with captures")
    if (len(index.source.events), len(index.output.events), len(run.diagnostics)) != (
        counters.source_events, counters.output_events, counters.diagnostics,
    ):
        raise WireError("counter totals disagree with trace")
    if b"".join(event.raw for event in index.source.events) != source:
        raise WireError("source event partition disagrees with captured source")
    if b"".join(event.raw for event in index.output.events) != target:
        raise WireError("output event partition disagrees with captured target")
    validate_decision(archive.config.source, run.decision, source, index.source.events)
    validate_diagnostics(index, run.diagnostics)
    TargetLayout(archive.config.target, index.output.events)

    profile = archive.config
    if profile.malformed is MalformedPolicy.STRICT and any(
        event.kind is SourceKind.MALFORMED for event in index.source.events
    ):
        raise WireError("strict source profile does not permit a completed malformed run")
    if profile.target.unmappable is UnmappablePolicy.STRICT and any(
        event.kind is OutputKind.FALLBACK for event in index.output.events
    ):
        raise WireError("strict target profile does not permit fallback bytes")
    if profile.target.unmappable is UnmappablePolicy.REPLACE and any(
        event.kind is OutputKind.FALLBACK and event.rendered != "?"
        for event in index.output.events
    ):
        raise WireError("target fallback bytes do not match the configured replacement")


def _metadata(archive: Archive) -> dict[str, Any]:
    run = archive.result
    return {
        "version": 1,
        "unicode": archive.unicode_version,
        "config": archive.config.as_dict(),
        "source_sha256": run.source_sha256,
        "target_sha256": run.target_sha256,
        "decision": pack_decision(run.decision),
        "counters": pack_counters(run.counters),
    }


def write_archive(
    stream: BinaryIO,
    archive: Archive,
    *,
    limits: ArchiveLimits = ArchiveLimits(),
) -> int:
    validate_structure(archive)
    result = archive.result
    trace = {
        "source": [pack_source(event) for event in result.source_events or ()],
        "output": [pack_output(event) for event in result.output_events or ()],
        "diagnostics": [pack_diagnostic(item) for item in result.diagnostics or ()],
    }
    sections = ArchiveSections(
        metadata=encode_json(_metadata(archive)),
        source=_bytes(result.source, "source"),
        target=_bytes(result.target, "target"),
        trace=encode_json(trace),
    )
    return write_container(stream, sections, limits)


def read_archive(stream: BinaryIO, *, limits: ArchiveLimits = ArchiveLimits()) -> Archive:
    sections = read_container(stream, limits)
    try:
        keys = ("version", "unicode", "config", "source_sha256",
                "target_sha256", "decision", "counters")
        header = object_fields(decode_json(sections.metadata), keys)
        if count(header["version"]) != 1:
            raise WireError("unsupported archive metadata version")
        trace = object_fields(decode_json(sections.trace), ("source", "output", "diagnostics"))
        result = Result(
            read_decision(header["decision"]),
            digest(header["source_sha256"]),
            digest(header["target_sha256"]),
            read_counters(header["counters"]),
            sections.source,
            sections.target,
            tuple(read_source(item) for item in sequence(trace["source"])),
            tuple(read_output(item) for item in sequence(trace["output"])),
            tuple(read_diagnostic(item) for item in sequence(trace["diagnostics"])),
        )
        archive = Archive(SessionConfig.from_dict(header["config"]), result, text(header["unicode"]))
        validate_structure(archive)
        return archive
    except WireError:
        raise
    except (TypeError, UnicodeError, ValueError) as error:
        raise WireError(f"invalid archive evidence: {error}") from error


def save_archive(
    path: Path,
    archive: Archive,
    *,
    limits: ArchiveLimits = ArchiveLimits(),
    replace: bool = False,
) -> int:
    """Publish an fsynced temporary file to a name on the same filesystem."""
    path = Path(path)
    cleanup = None
    try:
        with NamedTemporaryFile(dir=path.parent, prefix=".glyphferry-", delete=False) as temp:
            cleanup = Path(temp.name)
            size = write_archive(temp, archive, limits=limits)
            temp.flush()
            os.fsync(temp.fileno())
        if replace:
            os.replace(cleanup, path)
        else:
            os.link(cleanup, path)
        return size
    finally:
        if cleanup is not None:
            cleanup.unlink(missing_ok=True)


def load_archive(path: Path, *, limits: ArchiveLimits = ArchiveLimits()) -> Archive:
    with Path(path).open("rb") as stream:
        return read_archive(stream, limits=limits)
