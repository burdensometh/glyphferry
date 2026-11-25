"""Reconcile package contents and report the cost of individual log records."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from glyphferry.session.audit import AuditIssue, audit_archive
from glyphferry.session.package import PackageReader
from glyphferry.spans.evidence import summarize
from glyphferry.spans.model import ByteRange


@dataclass(frozen=True, slots=True)
class RecordSummary:
    name: str
    source: ByteRange
    target: ByteRange | None
    source_sha256: str | None
    target_sha256: str | None
    encoding: str | None
    removed_bytes: int
    reused_bytes: int
    issue_count: int
    error: str | None


@dataclass(frozen=True, slots=True)
class PackageIssue:
    record: str
    issue: AuditIssue


@dataclass(frozen=True, slots=True)
class PackageAudit:
    records: tuple[RecordSummary, ...]
    issues: tuple[PackageIssue, ...]
    declared_source_bytes: int
    delivered_bytes: int
    encodings: tuple[tuple[str, int], ...]
    failure_bytes: int

    @property
    def verified(self) -> bool:
        return not self.issues


def audit_package(reader: PackageReader, *, replay: bool = True) -> PackageAudit:
    records = []
    issues = []
    encodings: Counter[str] = Counter()
    failure_bytes = 0
    for item in reader.entries:
        record = item.record
        if item.failure is not None:
            failure_bytes += len(record.extent)
            records.append(RecordSummary(
                record.name, record.extent, None, record.source_sha256, None, None,
                0, 0, 0, item.failure,
            ))
            continue
        try:
            archive = reader.load(record.name).archive
            relation = summarize(archive.index())
        except (OSError, ValueError) as error:
            issues.append(PackageIssue(record.name, AuditIssue("record-load", str(error))))
            records.append(RecordSummary(
                record.name, record.extent, item.target, record.source_sha256, None, None,
                0, 0, 1, str(error),
            ))
            continue
        checked = audit_archive(archive) if replay else None
        if checked is not None:
            issues.extend(PackageIssue(record.name, problem) for problem in checked.issues)
        decision = archive.result.decision
        encodings[decision.encoding.value] += 1
        records.append(RecordSummary(
            record.name,
            record.extent,
            item.target,
            relation.source.digest,
            relation.output.digest,
            decision.encoding.value,
            sum(map(len, relation.unmapped)),
            sum(map(len, relation.reused_origins)),
            0 if checked is None else len(checked.issues),
            None,
        ))
    return PackageAudit(
        tuple(records), tuple(issues), reader.source_bytes, reader.target_bytes,
        tuple(sorted(encodings.items())), failure_bytes,
    )
