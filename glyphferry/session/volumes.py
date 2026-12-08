"""Hard byte-budget splitting of a finished conversion into independent volumes.

The complete input is decoded and normalized once through the ordinary session
machinery, so marker handling, normalization, newline and malformed policies keep
their exact whole-stream semantics. The committed target payload events are then
packed, in order, into a sequence of volumes that each stay within a hard byte
budget.

A volume is independently decodable: it carries whatever preamble, plane shifts
and closing shift its target profile requires. Payload events are never split
across volumes; each volume is grown to the last complete atom that still fits.
A standalone atom that cannot fit even alone is reported, with its global source
interval, instead of being partially published.

Every volume keeps a local trace with zero-based target coordinates while its
origin ranges stay in the global source coordinate system, so any in-volume byte
can be reconciled back to the original input. Control bytes produced for a
volume (preamble, shifts, terminator) are tracked separately from payload.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from typing import Iterable

from glyphferry.decoder.shiftlog import ESCAPE, ShiftPlane, shift_bytes
from glyphferry.encoder.profile import OutputProfile
from glyphferry.input.profile import Encoding, MARKERS
from glyphferry.session.config import SessionConfig
from glyphferry.session.engine import transcode
from glyphferry.session.ledger import Result
from glyphferry.spans.index import SpanIndex
from glyphferry.spans.model import (
    ByteRange,
    OutputEvent,
    OutputKind,
    union,
)

PAYLOAD_KINDS = (OutputKind.SCALAR, OutputKind.FALLBACK)


class VolumeBudgetError(ValueError):
    """Raised by strict callers when a standalone atom exceeds the byte budget."""

    def __init__(self, budget: int, entry: "OverflowEntry") -> None:
        self.budget = budget
        self.entry = entry
        super().__init__(
            f"target atom of {entry.atom_size} bytes at global target "
            f"[{entry.target.start}, {entry.target.end}) exceeds budget {budget}; "
            f"source interval {entry.sources}"
        )


@dataclass(frozen=True, slots=True)
class OverflowEntry:
    """A payload atom that cannot fit into any volume and is never split."""

    index: int
    target: ByteRange
    kind: OutputKind
    atom_size: int
    sources: tuple[ByteRange, ...]
    requested: str
    rendered: str

    def __post_init__(self) -> None:
        if self.atom_size != len(self.target):
            raise ValueError("overflow atom size disagrees with its target extent")
        if self.kind not in PAYLOAD_KINDS or not self.sources:
            raise ValueError("overflow entry must describe a sourced payload atom")


@dataclass(frozen=True, slots=True)
class Volume:
    """One independently decodable target slice and its local trace."""

    sequence: int
    data: bytes
    events: tuple[OutputEvent, ...]
    source_coverage: tuple[ByteRange, ...]
    target_span: ByteRange
    sha256: str

    def __post_init__(self) -> None:
        if type(self.sequence) is not int or self.sequence < 0:
            raise ValueError("volume sequence must be nonnegative")
        if not self.events:
            raise ValueError("a volume must carry at least one event")
        if b"".join(event.raw for event in self.events) != self.data:
            raise ValueError("volume events do not reconstruct its bytes")
        if self.target_span != ByteRange(0, len(self.data)):
            raise ValueError("volume target span must cover its local bytes")
        if sha256(self.data).hexdigest() != self.sha256:
            raise ValueError("volume digest disagrees with its bytes")
        if self.source_coverage != union(self.source_coverage):
            raise ValueError("volume source coverage must be coalesced")

    @property
    def size(self) -> int:
        return len(self.data)

    def _events_in(self, local_span: ByteRange) -> tuple[OutputEvent, ...]:
        if not self.target_span.contains(local_span):
            raise ValueError(f"{local_span} outside volume {self.target_span}")
        if not local_span:
            return ()
        return tuple(
            event for event in self.events
            if event.extent.overlaps(local_span)
        )

    def origins(self, local_span: ByteRange) -> tuple[ByteRange, ...]:
        """Global source intervals contributing to a volume-local target span."""
        return union(
            origin
            for event in self._events_in(local_span)
            for origin in event.origins
        )

    def control(self, local_span: ByteRange | None = None) -> tuple[ByteRange, ...]:
        """Volume-local byte intervals occupied by preamble, shifts and terminator."""
        span = self.target_span if local_span is None else local_span
        return union(
            intersection
            for event in self._events_in(span)
            if event.kind not in PAYLOAD_KINDS
            if (intersection := event.extent.intersection(span)) is not None
        )


def _event_plane(profile: OutputProfile, event: OutputEvent, current: ShiftPlane) -> ShiftPlane:
    """Resolve the ShiftLog plane a rendered payload byte must occupy.

    Mirrors TargetEncoder._shiftlog_payload: literal escape, tab/LF/CR and ASCII
    stay in the ASCII plane; Greek letters require the Greek plane.
    """
    if profile.encoding is not Encoding.SHIFTLOG:
        return current
    code = ord(event.rendered)
    if code == ESCAPE or code in (0x09, 0x0A, 0x0D) or code <= 0x7F:
        return ShiftPlane.ASCII
    return ShiftPlane.GREEK


class _VolumeWriter:
    """Rebuild self-contained target events for one volume under a byte ceiling."""

    def __init__(self, profile: OutputProfile, budget: int, sequence: int) -> None:
        self.profile = profile
        self.budget = budget
        self.sequence = sequence
        self._events: list[OutputEvent] = []
        self._plane = ShiftPlane.ASCII
        self._position = 0
        self._preamble_bytes = 0

    @property
    def size(self) -> int:
        return self._position

    @property
    def payload_bytes(self) -> int:
        return self._position - self._preamble_bytes

    def preamble_size(self) -> int:
        return self._preamble_bytes

    def _control(self, kind: OutputKind, raw: bytes) -> OutputEvent:
        event = OutputEvent(ByteRange(self._position, self._position + len(raw)), kind, raw)
        self._position = event.extent.end
        return event

    def open_preamble(self) -> None:
        if self.profile.preamble:
            raw = MARKERS[self.profile.encoding]
            self._events.append(self._control(OutputKind.PREAMBLE, raw))
            self._preamble_bytes = len(raw)

    def _closing_cost_for(self, plane: ShiftPlane) -> int:
        """Bytes required to leave a volume ending in ``plane`` independently closed."""
        if self.profile.close_shift and plane is not ShiftPlane.ASCII:
            return len(shift_bytes(ShiftPlane.ASCII))
        return 0

    def fit_cost(self, event: OutputEvent) -> int:
        """Bytes that appending this payload atom would add to the open volume.

        Includes the plane shift the atom needs plus the closing shift that must
        still fit, evaluated against the plane in force after appending.
        """
        if event.kind not in PAYLOAD_KINDS:
            raise ValueError("only payload atoms are packed")
        cost = len(event.raw)
        if self.profile.encoding is Encoding.SHIFTLOG:
            plane = _event_plane(self.profile, event, self._plane)
            if plane is not self._plane:
                cost += len(shift_bytes(plane))
        else:
            plane = self._plane
        cost += self._closing_cost_for(plane)
        return cost

    def append(self, event: OutputEvent) -> bool:
        """Append a payload atom when it fits; return False when the volume is full."""
        if self.size + self.fit_cost(event) > self.budget:
            return False
        if self.profile.encoding is Encoding.SHIFTLOG:
            plane = _event_plane(self.profile, event, self._plane)
            if plane is not self._plane:
                self._events.append(self._control(OutputKind.SHIFT, shift_bytes(plane)))
                self._plane = plane
        span = ByteRange(self._position, self._position + len(event.raw))
        self._events.append(
            OutputEvent(
                span, event.kind, event.raw, event.origins,
                event.requested, event.rendered,
            )
        )
        self._position = span.end
        return True

    def finish(self) -> Volume:
        raw = shift_bytes(ShiftPlane.ASCII)
        if self.profile.close_shift and self._plane is not ShiftPlane.ASCII:
            if self.size + len(raw) > self.budget:
                raise AssertionError("closing shift exceeds the byte budget")
            self._events.append(self._control(OutputKind.TERMINATOR, raw))
            self._plane = ShiftPlane.ASCII
        events = tuple(self._events)
        data = b"".join(event.raw for event in events)
        coverage = union(origin for event in events for origin in event.origins)
        return Volume(
            self.sequence,
            data,
            events,
            coverage,
            ByteRange(0, len(data)),
            sha256(data).hexdigest(),
        )


@dataclass(frozen=True, slots=True)
class VolumeSet:
    """The ordered, independently decodable volumes produced from one run."""

    config: SessionConfig
    budget: int
    volumes: tuple[Volume, ...]
    overflow: tuple[OverflowEntry, ...]
    source_extent: ByteRange
    target_extent: ByteRange
    result: Result

    def __post_init__(self) -> None:
        if type(self.budget) is not int or self.budget < 1:
            raise ValueError("byte budget must be a positive integer")
        # Zero volumes is valid only when every payload atom overflowed.
        if not self.volumes and not self.overflow:
            raise ValueError("a volume set must publish volumes or report overflow")
        for offset, volume in enumerate(self.volumes):
            if volume.sequence != offset:
                raise ValueError("volume sequences must be consecutive from zero")
            if volume.size > self.budget:
                raise ValueError("a volume exceeds the byte budget")
        covered = union(
            span for volume in self.volumes for span in volume.source_coverage
        )
        if covered and not (
            self.source_extent.start <= covered[0].start
            and covered[-1].end <= self.source_extent.end
        ):
            raise ValueError("volume origins fall outside the global source extent")

    @property
    def published_bytes(self) -> int:
        return sum(volume.size for volume in self.volumes)

    @property
    def is_complete(self) -> bool:
        return not self.overflow

    def require_complete(self) -> None:
        """Raise VolumeBudgetError if any payload atom could not be published."""
        if self.overflow:
            raise VolumeBudgetError(self.budget, self.overflow[0])

    def locate(self, volume: int, local_span: ByteRange) -> tuple[ByteRange, ...]:
        """Map a volume-local target span to global original source intervals."""
        if type(volume) is not int or not 0 <= volume < len(self.volumes):
            raise IndexError("volume index out of range")
        return self.volumes[volume].origins(local_span)

    def control_bytes(self, volume: int) -> tuple[ByteRange, ...]:
        """Report the volume-local control byte intervals of one volume."""
        if type(volume) is not int or not 0 <= volume < len(self.volumes):
            raise IndexError("volume index out of range")
        return self.volumes[volume].control()

    def global_trace(self) -> SpanIndex:
        """Original whole-conversion trace in global source/target coordinates."""
        return self.result.trace()


def _payload_events(result: Result) -> tuple[OutputEvent, ...]:
    if result.output_events is None or result.source_events is None:
        raise ValueError("volume splitting requires full event capture")
    payload = tuple(
        event for event in result.output_events if event.kind in PAYLOAD_KINDS
    )
    if not payload:
        raise ValueError("conversion produced no publishable payload")
    return payload


def split_volumes(
    result: Result,
    config: SessionConfig,
    budget: int,
) -> VolumeSet:
    """Pack a finished conversion's target payload atoms into hard-budget volumes.

    The result is the output of a full run under ``config``; the same config is
    supplied because the result object does not retain its target profile. The
    payload atoms are kept intact and each volume is grown to the last atom that
    still fits alongside the preamble, plane shifts and closing shift it needs.
    Atoms that cannot fit alone become overflow entries and are skipped rather
    than partially emitted.
    """
    if not isinstance(result, Result):
        raise TypeError("expected a conversion Result")
    if not isinstance(config, SessionConfig):
        raise TypeError("expected a SessionConfig")
    if type(budget) is not int or budget < 1:
        raise ValueError("byte budget must be a positive integer")

    profile = config.target
    payload = _payload_events(result)
    fixed = len(MARKERS[profile.encoding]) if profile.preamble else 0
    if fixed > budget:
        raise ValueError(
            f"target preamble of {fixed} bytes does not fit the byte budget {budget}"
        )

    volumes: list[Volume] = []
    overflow: list[OverflowEntry] = []
    writer = _VolumeWriter(profile, budget, 0)
    writer.open_preamble()

    for index, event in enumerate(payload):
        while True:
            if writer.append(event):
                break
            if writer.payload_bytes == 0:
                # The open volume holds only framing bytes: the atom cannot fit
                # alone, so it is reported and never partially emitted.
                overflow.append(OverflowEntry(
                    index,
                    event.extent,
                    event.kind,
                    len(event.raw),
                    event.origins,
                    event.requested,
                    event.rendered,
                ))
                break
            volumes.append(writer.finish())
            writer = _VolumeWriter(profile, budget, len(volumes))
            writer.open_preamble()

    # Seal the trailing writer only when it carries payload; a writer reduced to
    # a bare preamble after overflow publishes nothing.
    if writer.payload_bytes > 0:
        volumes.append(writer.finish())

    trace = result.trace()
    return VolumeSet(
        config,
        budget,
        tuple(volumes),
        tuple(overflow),
        trace.source.extent,
        trace.output.extent,
        result,
    )


def transcode_volumes(
    chunks: Iterable[bytes],
    config: SessionConfig,
    budget: int,
) -> VolumeSet:
    """Decode and normalize the full input once, then publish hard-budget volumes."""
    if not isinstance(config, SessionConfig):
        raise TypeError("expected a SessionConfig")
    return split_volumes(transcode(chunks, config), config, budget)
