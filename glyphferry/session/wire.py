"""GlyphFerry archive wire format, independent of the conversion engine."""

from __future__ import annotations

import json
import re
from dataclasses import fields
from typing import Any, Iterable

from glyphferry.input.profile import Encoding, InputDecision
from glyphferry.normalization.canonical import NormalizationStats
from glyphferry.normalization.newlines import NewlineStats
from glyphferry.session.ledger import Counters
from glyphferry.spans.model import (
    ByteRange, Diagnostic, OutputEvent, OutputKind, Scalar, SourceEvent, SourceKind,
)


class WireError(ValueError):
    """Archive input does not satisfy the interchange schema."""


_HEX = re.compile(r"[0-9a-f]*")


def object_fields(value: Any, required: Iterable[str]) -> dict[str, Any]:
    names = set(required)
    if type(value) is not dict or set(value) != names:
        raise WireError(f"expected object with keys {', '.join(sorted(names))}")
    return value


def sequence(value: Any) -> list[Any]:
    if type(value) is not list:
        raise WireError("expected array")
    return value


def text(value: Any) -> str:
    if type(value) is not str:
        raise WireError("expected string")
    if any(0xD800 <= ord(char) <= 0xDFFF for char in value):
        raise WireError("string contains a surrogate")
    return value


def count(value: Any) -> int:
    if type(value) is not int or value < 0:
        raise WireError("expected nonnegative integer")
    return value


def hex_bytes(value: Any) -> bytes:
    value = text(value)
    if len(value) % 2 or not _HEX.fullmatch(value):
        raise WireError("expected lowercase hexadecimal bytes")
    return bytes.fromhex(value)


def digest(value: Any) -> str:
    value = text(value)
    if len(value) != 64 or not _HEX.fullmatch(value):
        raise WireError("expected lowercase SHA-256")
    return value


def decode_json(data: bytes) -> Any:
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise WireError(f"duplicate key {key!r}")
            result[key] = value
        return result

    def invalid(constant):
        raise WireError(f"invalid JSON constant {constant!r}")

    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid)
    except (UnicodeError, json.JSONDecodeError, RecursionError, ValueError) as error:
        if isinstance(error, WireError):
            raise
        raise WireError("invalid JSON document") from error


def encode_json(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=True, allow_nan=False, separators=(",", ":"), sort_keys=True
    ).encode("ascii")


def pack_extent(span: ByteRange) -> list[int]:
    return [span.start, span.end]


def read_extent(value: Any) -> ByteRange:
    value = sequence(value)
    if len(value) != 2:
        raise WireError("a byte extent requires two coordinates")
    return ByteRange(count(value[0]), count(value[1]))


def read_origins(value: Any) -> tuple[ByteRange, ...]:
    return tuple(read_extent(item) for item in sequence(value))


def pack_scalar(scalar: Scalar) -> dict[str, Any]:
    return {
        "char": scalar.char,
        "origins": [pack_extent(span) for span in scalar.origins],
    }


def read_scalar(value: Any) -> Scalar:
    body = object_fields(value, ("char", "origins"))
    return Scalar(text(body["char"]), read_origins(body["origins"]))


def pack_source(event: SourceEvent) -> dict[str, Any]:
    return {
        "range": pack_extent(event.extent),
        "kind": event.kind.value,
        "bytes": event.raw.hex(),
        "text": event.text,
        "reason": event.reason,
    }


def read_source(value: Any) -> SourceEvent:
    body = object_fields(value, ("range", "kind", "bytes", "text", "reason"))
    return SourceEvent(
        read_extent(body["range"]), SourceKind(text(body["kind"])),
        hex_bytes(body["bytes"]), text(body["text"]), text(body["reason"]),
    )


def pack_output(event: OutputEvent) -> dict[str, Any]:
    return {
        "range": pack_extent(event.extent),
        "kind": event.kind.value,
        "bytes": event.raw.hex(),
        "origins": [pack_extent(span) for span in event.origins],
        "requested": event.requested,
        "rendered": event.rendered,
    }


def read_output(value: Any) -> OutputEvent:
    body = object_fields(value, ("range", "kind", "bytes", "origins", "requested", "rendered"))
    return OutputEvent(
        read_extent(body["range"]), OutputKind(text(body["kind"])),
        hex_bytes(body["bytes"]), read_origins(body["origins"]),
        text(body["requested"]), text(body["rendered"]),
    )


def pack_diagnostic(item: Diagnostic) -> dict[str, Any]:
    return {
        "stage": item.stage,
        "reason": item.reason,
        "origins": [pack_extent(span) for span in item.origins],
        "bytes": item.raw.hex(),
        "character": item.character,
    }


def read_diagnostic(value: Any) -> Diagnostic:
    body = object_fields(value, ("stage", "reason", "origins", "bytes", "character"))
    return Diagnostic(
        text(body["stage"]), text(body["reason"]), read_origins(body["origins"]),
        hex_bytes(body["bytes"]), text(body["character"]),
    )


def pack_decision(decision: InputDecision) -> dict[str, Any]:
    return {
        "encoding": decision.encoding.value,
        "marker": decision.marker.hex(),
        "consumed": decision.consumed,
        "rule": decision.rule,
    }


def read_decision(value: Any) -> InputDecision:
    body = object_fields(value, ("encoding", "marker", "consumed", "rule"))
    marker = hex_bytes(body["marker"])
    consumed = count(body["consumed"])
    rule = text(body["rule"])
    if consumed not in (0, len(marker)) or rule not in ("explicit", "marker", "fallback"):
        raise WireError("inconsistent encoding decision")
    return InputDecision(Encoding(text(body["encoding"])), marker, consumed, rule)


def pack_counters(item: Counters) -> dict[str, Any]:
    return {
        "input_bytes": item.input_bytes,
        "emitted_bytes": item.emitted_bytes,
        "source_events": item.source_events,
        "output_events": item.output_events,
        "diagnostics": item.diagnostics,
        "normalization": {field.name: getattr(item.normalization, field.name)
                          for field in fields(NormalizationStats)},
        "newlines": {field.name: getattr(item.newlines, field.name)
                     for field in fields(NewlineStats)},
    }


def read_counters(value: Any) -> Counters:
    numeric = ("input_bytes", "emitted_bytes", "source_events", "output_events", "diagnostics")
    body = object_fields(value, (*numeric, "normalization", "newlines"))
    norm_names = tuple(field.name for field in fields(NormalizationStats))
    newline_names = tuple(field.name for field in fields(NewlineStats))
    norm = object_fields(body["normalization"], norm_names)
    lines = object_fields(body["newlines"], newline_names)
    return Counters(
        *(count(body[name]) for name in numeric),
        NormalizationStats(*(count(norm[name]) for name in norm_names)),
        NewlineStats(*(count(lines[name]) for name in newline_names)),
    )
