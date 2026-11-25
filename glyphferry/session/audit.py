"""Reconcile a recorded run using canonical text and actual target decoding."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable
from unicodedata import normalize, unidata_version

from glyphferry.decoder import decode_chunks
from glyphferry.encoder.profile import UnmappablePolicy
from glyphferry.input.chunks import partition
from glyphferry.input.profile import Encoding, MARKERS
from glyphferry.normalization.canonical import NormalForm
from glyphferry.normalization.newlines import NewlineMode
from glyphferry.session.archive import Archive, validate_structure
from glyphferry.session.config import MalformedPolicy
from glyphferry.session.engine import transcode
from glyphferry.spans.evidence import first_disagreement
from glyphferry.spans.model import ByteRange, OutputKind, SourceKind


@dataclass(frozen=True, slots=True)
class AuditIssue:
    code: str
    message: str
    extent: ByteRange | None = None


@dataclass(frozen=True, slots=True)
class Audit:
    issues: tuple[AuditIssue, ...]

    @property
    def ok(self) -> bool:
        return not self.issues


def _normalize_lines(value: str, mode: NewlineMode) -> str:
    if mode is NewlineMode.PRESERVE:
        return value
    unix = value.replace("\r\n", "\n").replace("\r", "\n")
    return unix if mode is NewlineMode.LF else unix.replace("\n", "\r\n")


def _expected_request(archive: Archive) -> str:
    """Use whole-segment standard-library normalization as an independent oracle."""
    config = archive.config
    output = []
    pieces = []
    form = config.normalization.form

    def emit() -> None:
        text = _normalize_lines("".join(pieces), config.newline)
        output.append(text if form is NormalForm.NONE else normalize(form.value, text))
        pieces.clear()

    for event in archive.result.source_events or ():
        if event.kind is SourceKind.SCALAR:
            pieces.append(event.text)
        elif event.kind is SourceKind.MALFORMED:
            if config.malformed is MalformedPolicy.STRICT:
                raise ValueError("strict source profile archived malformed input")
            if config.malformed is MalformedPolicy.REPLACE:
                pieces.append("\uFFFD")
            else:
                emit()
    emit()
    return "".join(output)


def _decoded_target(archive: Archive) -> tuple[str, tuple[AuditIssue, ...]]:
    cfg = archive.config.target
    target = archive.result.target or b""
    issues = []
    start = 0
    if cfg.preamble:
        preamble = MARKERS[cfg.encoding]
        if not target.startswith(preamble):
            return "", (AuditIssue("target-preamble", "declared target preamble is absent"),)
        start = len(preamble)
    chars = []
    body = target[start:]
    if cfg.encoding is not Encoding.SHIFTLOG:
        try:
            return body.decode(cfg.encoding.value), ()
        except UnicodeDecodeError as error:
            extent = ByteRange(start + error.start, start + error.end)
            return "", (AuditIssue("target-decode", error.reason, extent),)

    for event in decode_chunks((body,), cfg.encoding, start=start):
        if event.kind is SourceKind.MALFORMED:
            issues.append(AuditIssue("target-decode", event.reason, event.extent))
        elif event.kind is SourceKind.SCALAR:
            chars.append(event.text)
    return "".join(chars), tuple(issues)


def _check_terminator(archive: Archive) -> tuple[AuditIssue, ...]:
    events = archive.result.output_events or ()
    config = archive.config.target
    terminators = [event for event in events if event.kind is OutputKind.TERMINATOR]
    if terminators and (
        len(terminators) != 1 or events[-1] != terminators[0]
        or config.encoding is not Encoding.SHIFTLOG or not config.close_shift
        or terminators[0].raw != bytes.fromhex("1b41")
    ):
        return (AuditIssue("target-terminator", "unexpected target terminator"),)
    if config.encoding is not Encoding.SHIFTLOG or not config.close_shift:
        return ()
    plane = b"A"
    for event in events:
        if event.kind in (OutputKind.SHIFT, OutputKind.TERMINATOR):
            if event.raw not in (b"\x1bA", b"\x1bG"):
                return (AuditIssue("target-shift", "malformed target selector", event.extent),)
            plane = event.raw[-1:]
    if plane != b"A":
        return (AuditIssue("target-terminator", "target ended in Greek plane"),)
    return ()


def _request_issue(archive: Archive) -> AuditIssue | None:
    try:
        expected = _expected_request(archive)
    except ValueError as error:
        return AuditIssue("source-policy", str(error))
    request = "".join(event.requested for event in archive.result.output_events or ())
    if expected != request:
        return AuditIssue("requested-text", "output request differs from normalized source text")
    return None


def _fallback_issues(archive: Archive) -> tuple[AuditIssue, ...]:
    problems = []
    cfg = archive.config.target
    for event in archive.result.output_events or ():
        if event.kind is not OutputKind.FALLBACK:
            continue
        allowed = (
            cfg.encoding is Encoding.SHIFTLOG
            and cfg.unmappable is UnmappablePolicy.REPLACE
            and event.rendered == "?"
        )
        if not allowed:
            problems.append(AuditIssue("target-fallback", "unexpected replacement", event.extent))
    return tuple(problems)


def audit_archive(archive: Archive, *, cuts: Iterable[int] | None = None) -> Audit:
    """Check bytes, configuration, independent text semantics and replayed provenance."""
    try:
        validate_structure(archive)
    except ValueError as error:
        return Audit((AuditIssue("structure", str(error)),))

    issues = []
    if archive.unicode_version != unidata_version:
        issues.append(AuditIssue(
            "unicode-version",
            f"archive uses Unicode {archive.unicode_version}, runtime uses {unidata_version}",
        ))
    else:
        issue = _request_issue(archive)
        if issue is not None:
            issues.append(issue)

    decoded, target_issues = _decoded_target(archive)
    issues.extend(target_issues)
    issues.extend(_check_terminator(archive))
    issues.extend(_fallback_issues(archive))
    rendered = "".join(event.rendered for event in archive.result.output_events or ())
    if not target_issues and decoded != rendered:
        issues.append(AuditIssue("rendered-text", "physical target differs from output evidence"))

    if archive.unicode_version == unidata_version:
        issues.extend(_replay(archive, cuts))
    return Audit(tuple(issues))


def _replay(archive: Archive, cuts: Iterable[int] | None) -> tuple[AuditIssue, ...]:
    actual = archive.result
    source = actual.source or b""
    if cuts is None:
        cuts = (8192 for _ in range((len(source) + 8191) // 8192))
    chunks = (item.data for item in partition(source, cuts))
    try:
        expected = transcode(chunks, archive.config)
    except (UnicodeError, ValueError) as error:
        return (AuditIssue("replay-error", str(error)),)
    issues = []
    difference = first_disagreement(expected.target or b"", actual.target or b"")
    if difference is not None:
        issues.append(AuditIssue("target-bytes", "replayed target bytes differ", difference.span))
    for field in ("decision", "source_events", "output_events", "diagnostics", "counters"):
        if getattr(expected, field) != getattr(actual, field):
            issues.append(AuditIssue(field.replace("_", "-"), f"replay changed {field}"))
    return tuple(issues)
