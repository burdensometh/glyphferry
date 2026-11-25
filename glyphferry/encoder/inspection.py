"""Validate and inspect the target state at existing event boundaries."""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass

from glyphferry.decoder.shiftlog import ESCAPE, ShiftPlane
from glyphferry.encoder.profile import OutputProfile
from glyphferry.input.profile import Encoding, MARKERS
from glyphferry.spans.model import ByteRange, OutputEvent, OutputKind


@dataclass(frozen=True, slots=True)
class TargetBoundary:
    position: int
    plane: ShiftPlane
    scalar_count: int
    has_preamble: bool
    at_event_boundary: bool


class TargetLayout:
    """Check the state machine encoded in the target evidence and locate cut points."""

    def __init__(self, profile: OutputProfile, events: tuple[OutputEvent, ...]) -> None:
        self.profile = profile
        self.events = events
        self._positions = [0]
        self._states = [TargetBoundary(0, ShiftPlane.ASCII, 0, False, True)]
        self._validate()

    def _validate(self) -> None:
        for event in self.events:
            prior = self._states[-1]
            if event.extent.start != prior.position:
                raise ValueError("target events must cover contiguous bytes")
            state = self._advance(event, prior)
            self._positions.append(event.extent.end)
            self._states.append(state)
        final = self._states[-1]
        if self.profile.preamble != final.has_preamble:
            raise ValueError("target layout preamble disagrees with its profile")
        if self.profile.close_shift and final.plane is not ShiftPlane.ASCII:
            raise ValueError("target layout lacks its closing shift")

    def _advance(self, event: OutputEvent, state: TargetBoundary) -> TargetBoundary:
        plane = state.plane
        scalar_count = state.scalar_count
        preamble = state.has_preamble
        if event.kind is OutputKind.PREAMBLE:
            if state.position != 0 or not self.profile.preamble:
                raise ValueError("target preamble must be first and allowed by the profile")
            if MARKERS.get(self.profile.encoding) != event.raw:
                raise ValueError("target preamble bytes disagree with profile")
            preamble = True
        elif event.kind in (OutputKind.SHIFT, OutputKind.TERMINATOR):
            plane = self._selector(event, plane)
        else:
            self._validate_scalar(event, plane)
            scalar_count += 1
        return TargetBoundary(event.extent.end, plane, scalar_count, preamble, True)

    def _selector(self, event: OutputEvent, prior: ShiftPlane) -> ShiftPlane:
        if self.profile.encoding is not Encoding.SHIFTLOG:
            raise ValueError("Unicode target does not use plane shifts")
        if event.raw == b"\x1bA":
            selected = ShiftPlane.ASCII
        elif event.raw == b"\x1bG":
            selected = ShiftPlane.GREEK
        else:
            raise ValueError("unknown target selector")
        if selected is prior:
            raise ValueError("unexpected redundant target selector")
        if event.kind is OutputKind.TERMINATOR and (
            selected is not ShiftPlane.ASCII or event is not self.events[-1]
            or not self.profile.close_shift
        ):
            raise ValueError("unexpected target terminator")
        return selected

    def _validate_scalar(self, event: OutputEvent, plane: ShiftPlane) -> None:
        if self.profile.encoding is not Encoding.SHIFTLOG:
            if event.raw != event.rendered.encode(self.profile.encoding.value):
                raise ValueError("encoded scalar bytes differ from rendered text")
            return
        char = event.rendered
        value = ord(char)
        if value == ESCAPE:
            expected = bytes((ESCAPE, ESCAPE))
        elif value in (9, 10, 13):
            expected = bytes((value,))
        elif plane is ShiftPlane.ASCII:
            expected = b"" if value > 127 else bytes((value,))
        else:
            # Compute the plane assignment from the protocol's Unicode order.
            expected = b""
            alphabet = "αβγδεζηθικλμνξοπρστυφχψω"
            if char in alphabet:
                expected = bytes((0x41 + alphabet.index(char),))
        if expected != event.raw:
            raise ValueError("rendered scalar incompatible with target plane")

    @property
    def extent(self) -> ByteRange:
        return ByteRange(0, self._positions[-1])

    def boundary_at(self, position: int) -> TargetBoundary:
        if type(position) is not int or not 0 <= position <= self.extent.end:
            raise ValueError("position outside target layout")
        index = bisect_right(self._positions, position) - 1
        state = self._states[index]
        if state.position == position:
            return state
        return TargetBoundary(position, state.plane, state.scalar_count, state.has_preamble, False)

    def complete_atoms(self, extent: ByteRange) -> tuple[OutputEvent, ...]:
        if not self.extent.contains(extent):
            raise ValueError("selection outside target")
        if not extent:
            return ()
        first = self.boundary_at(extent.start)
        last = self.boundary_at(extent.end)
        if not first.at_event_boundary or not last.at_event_boundary:
            raise ValueError("selection cuts a physical target atom")
        start = bisect_right(self._positions, extent.start) - 1
        stop = bisect_right(self._positions, extent.end) - 1
        return self.events[start:stop]
