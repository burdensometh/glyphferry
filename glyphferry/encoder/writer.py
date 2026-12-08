"""Emit target bytes with a separate event for each control or scalar."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Iterator

from glyphferry.decoder.shiftlog import ESCAPE, GREEK_CHARS, ShiftPlane, shift_bytes
from glyphferry.encoder.profile import OutputProfile, UnmappablePolicy
from glyphferry.input.profile import Encoding, MARKERS
from glyphferry.spans.model import ByteRange, Diagnostic, OutputEvent, OutputKind, Scalar


class TargetEncodingError(UnicodeError):
    def __init__(self, scalar: Scalar, encoding: Encoding) -> None:
        self.scalar = scalar
        self.encoding = encoding
        super().__init__(f"{scalar.char!r} is not representable in {encoding.value}")


@dataclass(frozen=True, slots=True)
class Encoded:
    events: tuple[OutputEvent, ...]
    diagnostic: Diagnostic | None = None

    @property
    def data(self) -> bytes:
        return b"".join(event.raw for event in self.events)


@dataclass(frozen=True, slots=True)
class TargetState:
    position: int
    plane: ShiftPlane
    opened: bool
    closed: bool


class TargetEncoder:
    def __init__(self, profile: OutputProfile) -> None:
        self.profile = profile
        self._position = 0
        self._plane = ShiftPlane.ASCII
        self._opened = False
        self._closed = False

    @classmethod
    def restore(cls, profile: OutputProfile, state: TargetState) -> "TargetEncoder":
        if not isinstance(state, TargetState):
            raise TypeError("expected a TargetState")
        if type(state.position) is not int or state.position < 0:
            raise ValueError("encoder position must be a nonnegative integer")
        if not isinstance(state.plane, ShiftPlane):
            raise TypeError("encoder plane must be a ShiftPlane")
        if type(state.opened) is not bool or type(state.closed) is not bool:
            raise TypeError("encoder flags must be bool")
        if state.closed:
            raise ValueError("cannot restore a closed encoder")
        if profile.encoding is not Encoding.SHIFTLOG and state.plane is not ShiftPlane.ASCII:
            raise ValueError("a non-shiftlog target cannot hold a shift plane")
        encoder = cls(profile)
        encoder._position = state.position
        encoder._plane = state.plane
        encoder._opened = state.opened
        return encoder

    @property
    def state(self) -> TargetState:
        return TargetState(self._position, self._plane, self._opened, self._closed)

    def _control(self, kind: OutputKind, raw: bytes) -> OutputEvent:
        span = ByteRange(self._position, self._position + len(raw))
        event = OutputEvent(span, kind, raw)
        self._position = span.end
        return event

    def open(self) -> Encoded:
        if self._closed:
            raise ValueError("encoder is closed")
        if self._opened:
            return Encoded(())
        self._opened = True
        if not self.profile.preamble:
            return Encoded(())
        return Encoded((self._control(OutputKind.PREAMBLE, MARKERS[self.profile.encoding]),))

    def _shiftlog_payload(self, char: str) -> tuple[ShiftPlane, bytes]:
        code = ord(char)
        if code == ESCAPE:
            return self._plane, bytes((ESCAPE, ESCAPE))
        if code in (0x09, 0x0A, 0x0D):
            return self._plane, bytes((code,))
        if code <= 0x7F:
            return ShiftPlane.ASCII, bytes((code,))
        value = GREEK_CHARS.get(char)
        if value is None:
            raise ValueError("unassigned ShiftLog character")
        return ShiftPlane.GREEK, bytes((value,))

    def _payload(self, char: str) -> tuple[ShiftPlane, bytes]:
        if self.profile.encoding is Encoding.SHIFTLOG:
            return self._shiftlog_payload(char)
        return self._plane, char.encode(self.profile.encoding.value)

    def push(self, scalar: Scalar) -> Encoded:
        if self._closed:
            raise ValueError("encoder is closed")
        rendered = scalar.char
        diagnostic = None
        kind = OutputKind.SCALAR
        try:
            plane, raw = self._payload(rendered)
        except ValueError as error:
            if self.profile.unmappable is UnmappablePolicy.STRICT:
                raise TargetEncodingError(scalar, self.profile.encoding) from error
            rendered = "?"
            plane, raw = self._payload(rendered)
            kind = OutputKind.FALLBACK
            diagnostic = Diagnostic("encode", "unmappable", scalar.origins, character=scalar.char)

        events = list(self.open().events)
        if plane is not self._plane:
            events.append(self._control(OutputKind.SHIFT, shift_bytes(plane)))
            self._plane = plane
        span = ByteRange(self._position, self._position + len(raw))
        events.append(OutputEvent(span, kind, raw, scalar.origins, scalar.char, rendered))
        self._position = span.end
        return Encoded(tuple(events), diagnostic)

    def finish(self) -> Encoded:
        if self._closed:
            raise ValueError("encoder is closed")
        events = list(self.open().events)
        if self.profile.close_shift and self._plane is not ShiftPlane.ASCII:
            events.append(self._control(OutputKind.TERMINATOR, shift_bytes(ShiftPlane.ASCII)))
            self._plane = ShiftPlane.ASCII
        self._closed = True
        return Encoded(tuple(events))


def encode_scalars(scalars: Iterable[Scalar], profile: OutputProfile) -> Iterator[Encoded]:
    encoder = TargetEncoder(profile)
    for scalar in scalars:
        yield encoder.push(scalar)
    yield encoder.finish()
