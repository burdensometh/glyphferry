"""Input profiles and bounded initial marker detection."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Final


class Encoding(str, Enum):
    UTF8 = "utf-8"
    UTF16LE = "utf-16-le"
    UTF16BE = "utf-16-be"
    SHIFTLOG = "shiftlog"


class MarkerPolicy(str, Enum):
    STRIP = "strip"
    KEEP = "keep"
    REQUIRE = "require"
    FORBID = "forbid"


MARKERS: Final = {
    Encoding.UTF8: bytes.fromhex("efbbbf"),
    Encoding.UTF16LE: bytes.fromhex("fffe"),
    Encoding.UTF16BE: bytes.fromhex("feff"),
}


@dataclass(frozen=True, slots=True)
class InputProfile:
    encoding: Encoding | None = None
    fallback: Encoding = Encoding.UTF8
    marker: MarkerPolicy = MarkerPolicy.STRIP

    def __post_init__(self) -> None:
        if self.encoding is not None and not isinstance(self.encoding, Encoding):
            raise TypeError("encoding must be an Encoding or None")
        if not isinstance(self.fallback, Encoding):
            raise TypeError("fallback must be an Encoding")
        if not isinstance(self.marker, MarkerPolicy):
            raise TypeError("marker must be a MarkerPolicy")
        if self.encoding is Encoding.SHIFTLOG and self.marker is MarkerPolicy.REQUIRE:
            raise ValueError("shiftlog does not define an input marker")


@dataclass(frozen=True, slots=True)
class InputDecision:
    encoding: Encoding
    marker: bytes
    consumed: int
    rule: str


class InputMarkerError(ValueError):
    def __init__(self, code: str, prefix: bytes) -> None:
        self.code = code
        self.prefix = prefix
        super().__init__(f"{code}: initial bytes {prefix.hex()}")


class InitialProbe:
    """Retain only an undecided marker prefix. Release all payload when decided."""

    def __init__(self, profile: InputProfile) -> None:
        self.profile = profile
        self.pending = b""
        self.decision: InputDecision | None = None
        self._closed = False

    def _options(self) -> dict[Encoding, bytes]:
        if self.profile.encoding is Encoding.SHIFTLOG:
            return {}
        if self.profile.encoding is None:
            return dict(MARKERS)
        return {self.profile.encoding: MARKERS[self.profile.encoding]}

    def _select(
        self,
        encoding: Encoding | None,
        marker: bytes,
        prefix: bytes,
    ) -> InputDecision:
        if marker and self.profile.marker is MarkerPolicy.FORBID:
            raise InputMarkerError("unexpected-marker", prefix)
        if not marker and self.profile.marker is MarkerPolicy.REQUIRE:
            raise InputMarkerError("missing-marker", prefix)
        if self.profile.encoding is not None:
            selected = self.profile.encoding
            rule = "explicit"
        elif encoding is not None:
            selected = encoding
            rule = "marker"
        else:
            selected = self.profile.fallback
            rule = "fallback"
        consumed = 0 if self.profile.marker is MarkerPolicy.KEEP else len(marker)
        return InputDecision(selected, marker, consumed, rule)

    def feed(self, data: bytes) -> tuple[InputDecision | None, bytes]:
        if not isinstance(data, bytes):
            raise TypeError("input chunks must be bytes")
        if self._closed:
            raise ValueError("probe is closed")
        if self.decision is not None:
            return None, data
        options = self._options()
        prefix = self.pending
        cursor = 0
        while True:
            for encoding, marker in options.items():
                if prefix == marker:
                    decision = self._select(encoding, marker, prefix)
                    self.pending = b""
                    self.decision = decision
                    retained = marker[decision.consumed:]
                    return decision, retained + data[cursor:]
            if not any(marker.startswith(prefix) for marker in options.values()):
                decision = self._select(None, b"", prefix)
                self.pending = b""
                self.decision = decision
                return decision, prefix + data[cursor:]
            if cursor == len(data):
                self.pending = prefix
                return None, b""
            prefix += data[cursor:cursor + 1]
            cursor += 1

    def finish(self) -> tuple[InputDecision | None, bytes]:
        if self._closed:
            raise ValueError("probe is closed")
        if self.decision is not None:
            self._closed = True
            return None, b""
        pending = self.pending
        decision = self._select(None, b"", pending)
        self.decision = decision
        self.pending = b""
        self._closed = True
        return decision, pending
