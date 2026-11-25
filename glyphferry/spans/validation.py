"""Check that captured decisions, failures and replacements agree with the trace."""

from __future__ import annotations

from collections import Counter

from glyphferry.input.profile import Encoding, InputDecision, InputProfile, MARKERS, MarkerPolicy
from glyphferry.spans.index import SpanIndex
from glyphferry.spans.model import ByteRange, Diagnostic, OutputKind, SourceEvent, SourceKind


def _marker_for(profile: InputProfile, data: bytes) -> tuple[Encoding | None, bytes]:
    if profile.encoding is Encoding.SHIFTLOG:
        return None, b""
    if profile.encoding is not None:
        marker = MARKERS[profile.encoding]
        if data.startswith(marker):
            return profile.encoding, marker
        return None, b""
    for codec, marker in MARKERS.items():
        if data.startswith(marker):
            return codec, marker
    return None, b""


def _decision_for(profile: InputProfile, data: bytes) -> InputDecision:
    marker_encoding, marker = _marker_for(profile, data)
    if profile.marker is MarkerPolicy.FORBID and marker:
        raise ValueError("forbidden source marker present")
    if profile.marker is MarkerPolicy.REQUIRE and not marker:
        raise ValueError("required source marker absent")
    consumed = len(marker) if profile.marker is not MarkerPolicy.KEEP else 0
    if profile.encoding is not None:
        return InputDecision(profile.encoding, marker, consumed, "explicit")
    if marker_encoding is not None:
        return InputDecision(marker_encoding, marker, consumed, "marker")
    return InputDecision(profile.fallback, b"", 0, "fallback")


def validate_decision(
    profile: InputProfile,
    recorded: InputDecision,
    data: bytes,
    events: tuple[SourceEvent, ...],
) -> None:
    expected = _decision_for(profile, data)
    if recorded != expected:
        raise ValueError("source encoding decision disagrees with input prefix and profile")
    markers = tuple(event for event in events if event.kind is SourceKind.MARKER)
    if recorded.consumed == 0:
        if markers:
            raise ValueError("source trace stripped a marker that should remain literal")
        return
    extent = ByteRange(0, recorded.consumed)
    if len(markers) != 1 or markers[0].extent != extent or markers[0].raw != recorded.marker:
        raise ValueError("source marker trace disagrees with encoding decision")


def _decode_faults(index: SpanIndex) -> Counter[Diagnostic]:
    actual = Counter()
    for event in index.source.events:
        if event.kind is SourceKind.MALFORMED:
            item = Diagnostic("decode", event.reason, (event.extent,), raw=event.raw)
            actual[item] += 1
    return actual


def _encode_faults(index: SpanIndex) -> Counter[Diagnostic]:
    actual = Counter()
    for event in index.output.events:
        if event.kind is OutputKind.FALLBACK:
            item = Diagnostic("encode", "unmappable", event.origins, character=event.requested)
            actual[item] += 1
    return actual


def validate_diagnostics(index: SpanIndex, recorded: tuple[Diagnostic, ...]) -> None:
    decode = Counter()
    encode = Counter()
    for item in recorded:
        for span in item.origins:
            if not index.source.extent.contains(span):
                raise ValueError("diagnostic points beyond captured source")
        if item.stage == "decode":
            decode[item] += 1
        elif item.stage == "encode":
            encode[item] += 1
        else:
            raise ValueError(f"unexpected diagnostic stage {item.stage!r}")
    if decode != _decode_faults(index):
        raise ValueError("decoder diagnostics do not match the source partition")
    if encode != _encode_faults(index):
        raise ValueError("target fallback diagnostics do not match the output partition")


def source_bytes_at(index: SpanIndex, origins: tuple[ByteRange, ...]) -> bytes:
    """Read original bytes directly from an indexed trace with exact offsets."""
    chunks = []
    for origin in origins:
        for event in index.source.overlapping(origin):
            shared = event.extent.intersection(origin)
            if shared is not None:
                start = shared.start - event.extent.start
                stop = shared.end - event.extent.start
                chunks.append(event.raw[start:stop])
    return b"".join(chunks)


def validate_captured_origin(index: SpanIndex, diagnostic: Diagnostic) -> None:
    """Check an individual diagnostic against a caller-supplied source index."""
    observed = source_bytes_at(index, diagnostic.origins)
    if diagnostic.stage == "decode" and observed != diagnostic.raw:
        raise ValueError("diagnostic byte capture does not match indexed source")
