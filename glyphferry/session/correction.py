"""Source byte-interval corrections saved as deltas attached to archives.

A correction replaces one half-open interval ``[start, end)`` of an archived
UTF-8 source with legal UTF-8 replacement bytes. The replacement may change
the source length, and because normalization and the ShiftLog target plane
are stateful, bytes outside the interval can change their normalized text,
output coordinates and ShiftLog selector state. The only sound readback is
therefore the same oracle the archive was produced with: splice the delta into
the base source and re-run the archive's own :class:`SessionConfig` over the
complete corrected input.

The delta artifact is deliberately small: it records the fingerprints of the
exact baseline archive and source, the interval coordinates, the superseded
interval bytes (the pre-image) and the replacement bytes. It never stores the
unchanged prefix/suffix of the source, nor any input/output body or trace that
is not touched by the correction; the corrected archive and its bidirectional
coordinate queries are derived by re-transcoding at install time.

Deltas use their own digested length-delimited frame. Installing a delta onto
a different baseline, or reading a truncated/corrupt/tampered delta, raises
:class:`CorrectionError` (a :class:`~glyphferry.session.wire.WireError`).
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import Struct
from tempfile import NamedTemporaryFile
from typing import Any, BinaryIO
from unicodedata import unidata_version
import os

from glyphferry.input.profile import Encoding
from glyphferry.session.archive import Archive, save_archive, write_archive
from glyphferry.session.container import ArchiveLimits
from glyphferry.session.engine import transcode
from glyphferry.session.wire import (
    WireError, count, decode_json, digest, encode_json, object_fields, text,
)
from glyphferry.spans.model import ByteRange

__all__ = [
    "CORRECTION_MAGIC",
    "Correction",
    "CorrectionError",
    "CorrectionLimits",
    "CorrectionReceipt",
    "CorrectedLog",
    "SourceCorrection",
    "CorrectionDelta",
    "Delta",
    "Patch",
    "apply_correction",
    "apply_delta",
    "apply_patch",
    "archive_container_bytes",
    "audit_correction",
    "build_correction",
    "correct_archive",
    "patch_archive",
    "add_correction",
    "record_correction",
    "create_correction",
    "create_delta",
    "make_delta",
    "delta_for",
    "correction_for",
    "new_correction",
    "install_correction",
    "load_correction",
    "load_corrected",
    "open_corrected",
    "load_delta",
    "make_correction",
    "publish_correction",
    "read_corrected_archive",
    "read_correction",
    "read_delta",
    "save_correction",
    "save_delta",
    "verify_correction",
    "write_correction",
    "write_delta",
]


CORRECTION_MAGIC = b"GFDELTA\x01"
_KIND = "source-interval-correction"
_SCHEMA_VERSION = 1

_FRAME_HEADER = Struct(">BQ32s")
_FRAME_HEADER_SIZE = _FRAME_HEADER.size

_SECTION_METADATA = 1
_SECTION_INTERVAL = 2
_SECTION_REPLACEMENT = 3

_META_KEYS = (
    "base_archive_sha256",
    "base_source_sha256",
    "end",
    "kind",
    "original_length",
    "original_sha256",
    "reason",
    "replacement_length",
    "replacement_sha256",
    "start",
    "unicode",
    "version",
)


class CorrectionError(WireError):
    """A correction delta is malformed, corrupt, or bound to another baseline."""


@dataclass(frozen=True, slots=True)
class CorrectionLimits:
    """Wire size caps for a correction delta frame."""

    metadata: int = 1 << 20
    interval: int = 128 << 20
    replacement: int = 128 << 20

    def __post_init__(self) -> None:
        for amount in (self.metadata, self.interval, self.replacement):
            if type(amount) is not int or amount < 0:
                raise ValueError("correction section limits must be nonnegative integers")
            if amount >= 1 << 64:
                raise ValueError("correction section limit exceeds the wire length field")


@dataclass(frozen=True, slots=True)
class Correction:
    """One source interval correction bound to a frozen archive baseline.

    ``original`` is the exact base source bytes at ``[start, end)``; it is the
    pre-image of the patch, not a copy of unchanged body. ``replacement`` is
    the legal UTF-8 text that takes its place and may have a different length.
    """

    base_archive_sha256: str
    base_source_sha256: str
    start: int
    end: int
    original: bytes
    replacement: bytes
    unicode_version: str = unidata_version
    reason: str = ""

    def __post_init__(self) -> None:
        digest(self.base_archive_sha256)
        digest(self.base_source_sha256)
        if type(self.start) is not int or type(self.end) is not int:
            raise TypeError("correction coordinates must be integers")
        if self.start < 0 or self.end < self.start:
            raise CorrectionError("correction interval must satisfy 0 <= start <= end")
        if not isinstance(self.original, bytes) or not isinstance(self.replacement, bytes):
            raise TypeError("correction byte payloads must be bytes")
        if len(self.original) != self.end - self.start:
            raise CorrectionError("original interval bytes disagree with correction coordinates")
        if not isinstance(self.unicode_version, str) or not self.unicode_version:
            raise CorrectionError("correction requires the baseline Unicode version")
        if not isinstance(self.reason, str):
            raise TypeError("correction reason must be a string")
        try:
            self.replacement.decode("utf-8")
        except UnicodeDecodeError as error:
            raise CorrectionError("correction replacement must be legal UTF-8") from error

    @property
    def interval(self) -> ByteRange:
        return ByteRange(self.start, self.end)

    def splice(self, source: bytes) -> bytes:
        """Return ``source`` with this interval replaced by the correction."""
        if not isinstance(source, bytes):
            raise TypeError("source must be bytes")
        if source[self.start:self.end] != self.original:
            raise CorrectionError("correction interval pre-image does not match the source")
        return source[: self.start] + self.replacement + source[self.end :]

    def apply(
        self,
        archive: Archive,
        *,
        archive_limits: ArchiveLimits = ArchiveLimits(),
        verify_container: bool = True,
    ) -> Archive:
        """Install this delta on ``archive`` and return the corrected archive."""
        return apply_correction(
            archive,
            self,
            archive_limits=archive_limits,
            verify_container=verify_container,
        )

    def install(self, archive: Archive, **kwargs: Any) -> Archive:
        """Alias for :meth:`apply`."""
        return self.apply(archive, **kwargs)


# Descriptive aliases for callers that prefer delta/patch vocabulary.
SourceCorrection = Correction
CorrectionDelta = Correction
Delta = Correction
Patch = Correction


@dataclass(frozen=True, slots=True)
class CorrectionReceipt:
    path: Path
    size: int
    sha256: str


@dataclass(frozen=True, slots=True)
class CorrectedLog:
    """The installed view of a base archive plus its correction delta.

    ``archive`` is the fully re-transcoded corrected archive and supports every
    existing archive operation (audit, target verification, trace queries and
    re-publication) in corrected global coordinates.
    """

    base: Archive
    correction: Correction
    archive: Archive
    base_bytes: bytes | None = None

    @property
    def result(self):
        return self.archive.result

    @property
    def source(self) -> bytes:
        data = self.archive.result.source
        if not isinstance(data, bytes):
            raise CorrectionError("the corrected source capture is unavailable")
        return data

    @property
    def target(self) -> bytes:
        data = self.archive.result.target
        if not isinstance(data, bytes):
            raise CorrectionError("the corrected target capture is unavailable")
        return data

    def index(self):
        return self.archive.index()

    def explorer(self):
        return self.archive.result.explorer()

    def audit(self, *, cuts: Any = None):
        from glyphferry.session.audit import audit_archive

        return audit_archive(self.archive, cuts=cuts)

    def from_source(self, span: ByteRange):
        return self.index().from_source(span)

    def from_output(self, span: ByteRange):
        return self.index().from_output(span)

    def source_window(self, span: ByteRange):
        return self.explorer().source_at(span)

    def output_window(self, span: ByteRange):
        return self.explorer().output_at(span)

    def read_source(self, span: ByteRange) -> bytes:
        extent = ByteRange(0, len(self.source))
        if not extent.contains(span):
            raise ValueError(f"{span} outside corrected source {extent}")
        return self.source[span.start : span.end]

    def read_target(self, span: ByteRange) -> bytes:
        extent = ByteRange(0, len(self.target))
        if not extent.contains(span):
            raise ValueError(f"{span} outside corrected target {extent}")
        return self.target[span.start : span.end]

    def write_archive(self, stream: BinaryIO, *, limits: ArchiveLimits = ArchiveLimits()) -> int:
        return write_archive(stream, self.archive, limits=limits)


def _read_exact(stream: BinaryIO, size: int, label: str) -> bytes:
    blocks = bytearray()
    while len(blocks) < size:
        wanted = min(size - len(blocks), 65536)
        block = stream.read(wanted)
        if not isinstance(block, bytes):
            raise WireError(f"{label}: expected blocking binary source")
        if not block:
            raise WireError(f"{label}: unexpected end of input")
        if len(block) > wanted:
            raise WireError(f"{label}: source exceeded requested bytes")
        blocks.extend(block)
    return bytes(blocks)


def _write_exact(stream: BinaryIO, data: bytes) -> int:
    view = memoryview(data)
    position = 0
    while position < len(view):
        written = stream.write(view[position:])
        if type(written) is not int or not 0 < written <= len(view) - position:
            raise OSError(f"invalid correction write count {written!r}")
        position += written
    return position


def _write_frame(stream: BinaryIO, magic: bytes, entries: tuple[tuple[int, bytes, int], ...]) -> int:
    prepared: list[tuple[int, bytes]] = []
    for section_id, data, limit in entries:
        if not isinstance(data, bytes) or len(data) > limit:
            raise CorrectionError(
                f"correction section {section_id} exceeds its configured limit or is not bytes"
            )
        prepared.append((section_id, data))
    written = _write_exact(stream, magic)
    for section_id, data in prepared:
        header = _FRAME_HEADER.pack(section_id, len(data), sha256(data).digest())
        written += _write_exact(stream, header)
        written += _write_exact(stream, data)
    return written


def _read_frame(
    stream: BinaryIO,
    magic: bytes,
    expected: tuple[tuple[int, str, int], ...],
) -> dict[str, bytes]:
    if _read_exact(stream, len(magic), "correction magic") != magic:
        raise CorrectionError("bad correction delta magic or unsupported wire version")
    content: dict[str, bytes] = {}
    for section_id, name, limit in expected:
        header = _read_exact(stream, _FRAME_HEADER_SIZE, f"correction {name} header")
        actual_id, size, expected_digest = _FRAME_HEADER.unpack(header)
        if actual_id != section_id:
            raise CorrectionError(f"correction {name}: unexpected section id {actual_id}")
        if size > limit:
            raise CorrectionError(f"correction {name}: declared length exceeds configured limit")
        data = _read_exact(stream, size, f"correction {name}")
        if sha256(data).digest() != expected_digest:
            raise CorrectionError(f"correction {name} section digest mismatch")
        content[name] = data
    if stream.read(1) != b"":
        raise CorrectionError("trailing data after correction delta")
    return content


def _metadata(correction: Correction) -> dict[str, Any]:
    return {
        "kind": _KIND,
        "version": _SCHEMA_VERSION,
        "unicode": correction.unicode_version,
        "reason": correction.reason,
        "base_archive_sha256": correction.base_archive_sha256,
        "base_source_sha256": correction.base_source_sha256,
        "start": correction.start,
        "end": correction.end,
        "original_length": len(correction.original),
        "replacement_length": len(correction.replacement),
        "original_sha256": sha256(correction.original).hexdigest(),
        "replacement_sha256": sha256(correction.replacement).hexdigest(),
    }


def write_correction(
    stream: BinaryIO,
    correction: Correction,
    *,
    limits: CorrectionLimits = CorrectionLimits(),
) -> int:
    """Serialize a correction delta to a caller-owned binary stream."""
    if not isinstance(correction, Correction):
        raise TypeError("write_correction expects a Correction")
    if not isinstance(limits, CorrectionLimits):
        raise TypeError("limits must be a CorrectionLimits instance")
    metadata = encode_json(_metadata(correction))
    return _write_frame(stream, CORRECTION_MAGIC, (
        (_SECTION_METADATA, metadata, limits.metadata),
        (_SECTION_INTERVAL, correction.original, limits.interval),
        (_SECTION_REPLACEMENT, correction.replacement, limits.replacement),
    ))


write_delta = write_correction


def read_correction(
    stream: BinaryIO,
    *,
    limits: CorrectionLimits = CorrectionLimits(),
) -> Correction:
    """Read and fully authenticate a correction delta frame.

    Truncation, bad magic, digest mismatches, trailing bytes and inconsistent
    metadata all raise :class:`CorrectionError`.
    """
    if not isinstance(limits, CorrectionLimits):
        raise TypeError("limits must be a CorrectionLimits instance")
    try:
        sections = _read_frame(stream, CORRECTION_MAGIC, (
            (_SECTION_METADATA, "metadata", limits.metadata),
            (_SECTION_INTERVAL, "original", limits.interval),
            (_SECTION_REPLACEMENT, "replacement", limits.replacement),
        ))
        body = object_fields(decode_json(sections["metadata"]), _META_KEYS)
        if body["kind"] != _KIND or count(body["version"]) != _SCHEMA_VERSION:
            raise CorrectionError("unsupported correction delta kind or schema version")
        start = count(body["start"])
        end = count(body["end"])
        original = sections["original"]
        replacement = sections["replacement"]
        if len(original) != count(body["original_length"]):
            raise CorrectionError("original section length disagrees with metadata")
        if len(replacement) != count(body["replacement_length"]):
            raise CorrectionError("replacement section length disagrees with metadata")
        if sha256(original).hexdigest() != digest(body["original_sha256"]):
            raise CorrectionError("original interval digest mismatch")
        if sha256(replacement).hexdigest() != digest(body["replacement_sha256"]):
            raise CorrectionError("replacement digest mismatch")
        return Correction(
            base_archive_sha256=digest(body["base_archive_sha256"]),
            base_source_sha256=digest(body["base_source_sha256"]),
            start=start,
            end=end,
            original=original,
            replacement=replacement,
            unicode_version=text(body["unicode"]),
            reason=text(body["reason"]),
        )
    except CorrectionError:
        raise
    except (WireError, TypeError, UnicodeError, ValueError) as error:
        raise CorrectionError(f"invalid correction delta: {error}") from error


read_delta = read_correction


def archive_container_bytes(
    archive: Archive,
    *,
    limits: ArchiveLimits = ArchiveLimits(),
) -> bytes:
    """Canonical frozen container bytes whose fingerprint identifies a baseline."""
    buffer = BytesIO()
    write_archive(buffer, archive, limits=limits)
    return buffer.getvalue()


_SPAN_KEYS = ("span", "range", "interval", "extent")
_REPLACEMENT_KEYS = ("replacement", "new_bytes", "new", "data", "payload", "new_text")


def _parse_patch_args(args: tuple[Any, ...], kwargs: dict[str, Any]) -> tuple[int, int, bytes]:
    """Accept ``(start, end, replacement)`` or ``(ByteRange, replacement)``.

    Keyword forms such as ``span=ByteRange(...), replacement=b"..."`` and
    ``start=..., end=..., replacement=...`` are accepted as well.
    """
    span: ByteRange | None = None
    start = kwargs.pop("start", None)
    end = kwargs.pop("end", None)
    replacement: bytes | None = None
    for key in _SPAN_KEYS:
        if key in kwargs:
            if span is not None:
                raise TypeError("multiple interval specifications")
            span = kwargs.pop(key)
    for key in _REPLACEMENT_KEYS:
        if key in kwargs:
            if replacement is not None:
                raise TypeError("multiple replacement specifications")
            replacement = kwargs.pop(key)

    if len(args) == 3:
        arg_start, arg_end, arg_replacement = args
        if span is not None or start is not None or end is not None or replacement is not None:
            raise TypeError("mixing positional and keyword correction arguments")
        if isinstance(arg_start, ByteRange):
            raise TypeError("a ByteRange must be paired with the replacement as the next argument")
        return arg_start, arg_end, arg_replacement
    if len(args) == 2:
        first, second = args
        if isinstance(first, ByteRange):
            if span is not None or start is not None or end is not None:
                raise TypeError("mixing ByteRange positional and coordinate keyword arguments")
            span = first
            if replacement is not None:
                raise TypeError("multiple replacement specifications")
            replacement = second
        else:
            if start is not None or end is not None:
                raise TypeError("mixing positional and keyword interval coordinates")
            start, end = first, second
    elif len(args) == 1:
        only = args[0]
        if isinstance(only, ByteRange):
            if span is not None:
                raise TypeError("multiple interval specifications")
            span = only
        elif start is None:
            start = only
        else:
            raise TypeError("unexpected positional correction argument")
    elif args:
        raise TypeError("too many positional correction arguments")

    if span is not None:
        if not isinstance(span, ByteRange):
            raise TypeError("interval must be a ByteRange")
        if start is not None or end is not None:
            raise TypeError("cannot combine a ByteRange with start/end coordinates")
        start, end = span.start, span.end
    if start is None or end is None:
        raise TypeError("a correction interval [start, end) is required")
    if replacement is None:
        raise TypeError("correction replacement bytes are required")
    if not isinstance(replacement, bytes):
        raise TypeError("correction replacement must be bytes")
    if type(start) is not int or type(end) is not int:
        raise TypeError("correction coordinates must be integers")
    return start, end, replacement


def build_correction(
    archive: Archive,
    *args: Any,
    reason: str = "",
    archive_limits: ArchiveLimits = ArchiveLimits(),
    **kwargs: Any,
) -> Correction:
    """Create a delta for replacing ``archive`` source bytes ``[start, end)``.

    The interval may be given as ``(start, end)`` integers with the replacement
    bytes as the third positional argument, or as a single
    :class:`~glyphferry.spans.model.ByteRange` followed by the replacement.
    The baseline must be a UTF-8 archive and ``replacement`` must itself be
    legal UTF-8. The interval is captured verbatim as the delta pre-image; the
    delta fingerprint binds the exact canonical archive container.
    """
    if not isinstance(archive, Archive):
        raise TypeError("build_correction expects an Archive")
    start, end, replacement = _parse_patch_args(args, kwargs)
    source = archive.result.source
    if not isinstance(source, bytes):
        raise CorrectionError("the archived source capture is required to correct a byte interval")
    if archive.result.decision.encoding is not Encoding.UTF8:
        raise CorrectionError(
            "source interval corrections are restricted to UTF-8 archives; "
            f"the baseline source is {archive.result.decision.encoding.value}"
        )
    if start < 0 or end < start:
        raise CorrectionError("correction interval must satisfy 0 <= start <= end")
    if end > len(source):
        raise CorrectionError(
            f"correction interval [{start}, {end}) is outside the archived source "
            f"of {len(source)} bytes"
        )
    try:
        replacement.decode("utf-8")
    except UnicodeDecodeError as error:
        raise CorrectionError("correction replacement bytes must be legal UTF-8") from error
    if not isinstance(reason, str):
        raise TypeError("correction reason must be a string")

    original = source[start:end]
    baseline = archive_container_bytes(archive, limits=archive_limits)
    return Correction(
        base_archive_sha256=sha256(baseline).hexdigest(),
        base_source_sha256=archive.result.source_sha256,
        start=start,
        end=end,
        original=original,
        replacement=replacement,
        unicode_version=archive.unicode_version,
        reason=reason,
    )


make_correction = build_correction
create_correction = build_correction
add_correction = build_correction
record_correction = build_correction
create_delta = build_correction
make_delta = build_correction
delta_for = build_correction
correction_for = build_correction
new_correction = build_correction


def apply_correction(
    archive: Archive,
    correction: Correction,
    *,
    archive_limits: ArchiveLimits = ArchiveLimits(),
    verify_container: bool = True,
) -> Archive:
    """Install a delta on its bound baseline and re-transcode the full source.

    Returns a fresh :class:`Archive` with corrected global coordinates. The
    base archive is never mutated. A source-digest, interval pre-image or
    container fingerprint mismatch raises :class:`CorrectionError`.
    """
    if not isinstance(archive, Archive):
        raise TypeError("apply_correction expects an Archive")
    if not isinstance(correction, Correction):
        raise TypeError("apply_correction expects a Correction delta")
    source = archive.result.source
    if not isinstance(source, bytes):
        raise CorrectionError("the archived source capture is required to install a correction")
    if correction.base_source_sha256 != archive.result.source_sha256:
        raise CorrectionError(
            "delta baseline source digest does not match this archive; "
            "the delta was attached to a different baseline"
        )
    if source[correction.start : correction.end] != correction.original:
        raise CorrectionError(
            "delta interval pre-image disagrees with the baseline source; "
            "the delta does not belong to this archive"
        )
    if verify_container:
        baseline = archive_container_bytes(archive, limits=archive_limits)
        if sha256(baseline).hexdigest() != correction.base_archive_sha256:
            raise CorrectionError(
                "delta archive fingerprint does not match this archive container; "
                "the delta was installed onto a different baseline"
            )
    corrected_source = correction.splice(source)
    result = transcode((corrected_source,), archive.config)
    return Archive(archive.config, result, archive.unicode_version)


apply_delta = apply_correction
apply_patch = apply_correction


def correct_archive(
    archive: Archive,
    *args: Any,
    reason: str = "",
    archive_limits: ArchiveLimits = ArchiveLimits(),
    **kwargs: Any,
) -> Archive:
    """Build a correction for ``archive`` and immediately install it."""
    correction = build_correction(
        archive, *args, reason=reason, archive_limits=archive_limits, **kwargs
    )
    return apply_correction(archive, correction, archive_limits=archive_limits)


patch_archive = correct_archive


def audit_correction(
    archive: Archive,
    correction: Correction,
    *,
    cuts: Any = None,
    archive_limits: ArchiveLimits = ArchiveLimits(),
):
    """Install a delta and run the full archive audit on the corrected view."""
    from glyphferry.session.audit import audit_archive

    corrected = apply_correction(archive, correction, archive_limits=archive_limits)
    return audit_archive(corrected, cuts=cuts)


verify_correction = audit_correction


def save_correction(
    path: Path | str,
    correction: Correction,
    *,
    limits: CorrectionLimits = CorrectionLimits(),
    replace: bool = False,
) -> int:
    """Atomically publish a correction delta to ``path`` and return its size."""
    path = Path(path)
    cleanup: Path | None = None
    try:
        with NamedTemporaryFile(dir=path.parent, prefix=".glyphferry-delta-", delete=False) as temp:
            cleanup = Path(temp.name)
            size = write_correction(temp, correction, limits=limits)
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


save_delta = save_correction


def publish_correction(
    path: Path | str,
    correction: Correction,
    *,
    limits: CorrectionLimits = CorrectionLimits(),
    replace: bool = False,
) -> CorrectionReceipt:
    """Publish a delta and return a receipt with its physical SHA-256."""
    path = Path(path)
    cleanup: Path | None = None
    try:
        with NamedTemporaryFile(dir=path.parent, prefix=".glyphferry-delta-", delete=False) as temp:
            cleanup = Path(temp.name)
            size = write_correction(temp, correction, limits=limits)
            temp.flush()
            os.fsync(temp.fileno())
            digest = sha256()
            with cleanup.open("rb") as published:
                for block in iter(lambda: published.read(65536), b""):
                    digest.update(block)
            artifact_digest = digest.hexdigest()
        if replace:
            os.replace(cleanup, path)
        else:
            os.link(cleanup, path)
    finally:
        if cleanup is not None:
            cleanup.unlink(missing_ok=True)
    return CorrectionReceipt(path, size, artifact_digest)


def load_correction(
    path: Path | str,
    *,
    limits: CorrectionLimits = CorrectionLimits(),
) -> Correction:
    """Read a correction delta from a file path."""
    with Path(path).open("rb") as stream:
        return read_correction(stream, limits=limits)


load_delta = load_correction


def _coerce_base(base: Any, archive_limits: ArchiveLimits) -> tuple[Archive, bytes | None]:
    if isinstance(base, Archive):
        return base, None
    if isinstance(base, (str, Path)):
        blob = Path(base).read_bytes()
        return read_archive_blob(blob, archive_limits), blob
    if isinstance(base, bytes):
        return read_archive_blob(base, archive_limits), base
    if hasattr(base, "read"):
        blob = base.read()
        if not isinstance(blob, bytes):
            raise CorrectionError("the base archive stream must yield bytes")
        return read_archive_blob(blob, archive_limits), blob
    raise TypeError("base must be an Archive, path, bytes, or binary stream")


def read_archive_blob(blob: bytes, limits: ArchiveLimits) -> Archive:
    from glyphferry.session.archive import read_archive

    return read_archive(BytesIO(blob), limits=limits)


def _coerce_delta(delta: Any, correction_limits: CorrectionLimits) -> Correction:
    if isinstance(delta, Correction):
        return delta
    if isinstance(delta, (str, Path)):
        return load_correction(delta, limits=correction_limits)
    if hasattr(delta, "read"):
        return read_correction(delta, limits=correction_limits)
    raise TypeError("delta must be a Correction, path, or binary stream")


def load_corrected(
    base: Any,
    delta: Any,
    *,
    archive_limits: ArchiveLimits = ArchiveLimits(),
    correction_limits: CorrectionLimits = CorrectionLimits(),
) -> CorrectedLog:
    """Load a base archive and its delta from objects/paths/streams and install.

    When the base is supplied as physical bytes/path/stream, its container
    fingerprint is checked directly against the delta binding. Returns a
    :class:`CorrectedLog` with the re-transcoded corrected archive.
    """
    base_archive, base_blob = _coerce_base(base, archive_limits)
    correction = _coerce_delta(delta, correction_limits)
    if base_blob is not None and sha256(base_blob).hexdigest() != correction.base_archive_sha256:
        raise CorrectionError(
            "delta baseline fingerprint does not match the supplied base archive bytes"
        )
    corrected = apply_correction(
        base_archive, correction, archive_limits=archive_limits
    )
    return CorrectedLog(
        base=base_archive,
        correction=correction,
        archive=corrected,
        base_bytes=base_blob,
    )


def read_corrected_archive(
    base: Any,
    delta: Any,
    *,
    archive_limits: ArchiveLimits = ArchiveLimits(),
    correction_limits: CorrectionLimits = CorrectionLimits(),
) -> Archive:
    """Convenience wrapper around :func:`load_corrected` returning the Archive."""
    return load_corrected(
        base,
        delta,
        archive_limits=archive_limits,
        correction_limits=correction_limits,
    ).archive


open_corrected = load_corrected


def install_correction(
    base: Any,
    delta: Any,
    output: Path | str,
    *,
    replace: bool = False,
    archive_limits: ArchiveLimits = ArchiveLimits(),
    correction_limits: CorrectionLimits = CorrectionLimits(),
) -> int:
    """Install a delta and publish the derived corrected archive to ``output``.

    The original base archive and the delta sidecar are left untouched.
    """
    log = load_corrected(
        base,
        delta,
        archive_limits=archive_limits,
        correction_limits=correction_limits,
    )
    return save_archive(Path(output), log.archive, limits=archive_limits, replace=replace)
