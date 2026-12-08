"""Compact cross-process handoffs that carry pending state, not history.

A replay pause grows with every consumed source byte. A handoff instead
snapshots the undecided probe bytes, the decoder's partial unit, the pending
newline and normalization atoms, the encoder position and the stream
fingerprints, so its size grows only with unclosed state. The receiving
process validates the configuration and the visible target prefix, then
appends new output without reading back or rewriting the committed prefix.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from typing import BinaryIO
from unicodedata import unidata_version

from glyphferry.decoder.shiftlog import ShiftPlane
from glyphferry.encoder.sink import TargetSink
from glyphferry.encoder.writer import TargetState
from glyphferry.normalization.canonical import NormalizationStats, NormalizerState
from glyphferry.normalization.newlines import NewlineState, NewlineStats
from glyphferry.session.config import SessionConfig
from glyphferry.session.container import (
    ArchiveLimits, ArchiveSections, read_container, write_container,
)
from glyphferry.session.engine import Progress, Session, SessionState
from glyphferry.session.hashstate import PortableSha256, Sha256State
from glyphferry.session.journal import Pause, pause_from_sections
from glyphferry.session.ledger import Result
from glyphferry.session.wire import (
    WireError, count, decode_json, encode_json, hex_bytes, object_fields, pack_decision,
    pack_scalar, read_decision, read_scalar, sequence, text,
)


@dataclass(frozen=True, slots=True)
class Handoff:
    """A portable snapshot of an active run, independent of consumed input."""

    config: SessionConfig
    state: SessionState
    unicode_version: str = unidata_version

    def __post_init__(self) -> None:
        if not isinstance(self.config, SessionConfig):
            raise TypeError("handoff config is invalid")
        if not isinstance(self.state, SessionState):
            raise TypeError("handoff state is invalid")
        text(self.unicode_version)
        limit = self.config.normalization.unit_limit
        if limit is not None and len(self.state.normalizer.atoms) > limit:
            raise ValueError("handoff unit exceeds the configured normalization limit")

    @property
    def input_seen(self) -> int:
        return self.state.capture_size

    @property
    def input_classified(self) -> int:
        return self.state.ledger_input

    @property
    def target_committed(self) -> int:
        return self.state.ledger_output

    @property
    def target_digest(self) -> str:
        return PortableSha256(self.state.target_hash).hexdigest()


class HandoffSession:
    """Pause a captured stream as a compact snapshot another process can resume.

    The resumed run keeps whole-stream fingerprints, counters and physical
    coordinates, but retains no bytes or events from before the handoff.
    """

    def __init__(
        self, config: SessionConfig = SessionConfig(), *, target: BinaryIO | None = None
    ) -> None:
        sink = None if target is None else TargetSink(target)
        self._run = Session.portable(config, sink=sink)

    @classmethod
    def _adopt(cls, run: Session) -> "HandoffSession":
        session = cls.__new__(cls)
        session._run = run
        return session

    @property
    def progress(self) -> Progress:
        return self._run.progress

    def feed(self, data: bytes) -> Progress:
        return self._run.feed(data)

    def finish(self) -> Result:
        return self._run.finish()

    def handoff(self) -> Handoff:
        return Handoff(self._run.config, self._run.snapshot())

    @classmethod
    def resume(
        cls,
        handoff: Handoff,
        *,
        target: BinaryIO | None = None,
        existing_target: bytes | None = None,
        config: SessionConfig | None = None,
    ) -> "HandoffSession":
        if not isinstance(handoff, Handoff):
            raise TypeError("expected a Handoff")
        if handoff.unicode_version != unidata_version:
            raise WireError("handoff requires the same Unicode data version")
        if config is not None:
            if not isinstance(config, SessionConfig):
                raise TypeError("expected a SessionConfig")
            if config != handoff.config:
                raise ValueError("supplied config differs from the handoff")
        if target is not None:
            if existing_target is None:
                raise ValueError("resuming an external target requires its committed prefix")
            if len(existing_target) != handoff.target_committed:
                raise WireError("external target has the wrong extent")
            if sha256(existing_target).hexdigest() != handoff.target_digest:
                raise WireError("external target prefix does not match the handoff digest")
        elif existing_target is not None:
            raise ValueError("existing target requires an append destination")
        sink = None if target is None else TargetSink(target, start=handoff.target_committed)
        return cls._adopt(Session.restore(handoff.config, handoff.state, sink=sink))


def write_handoff(
    stream: BinaryIO, handoff: Handoff, *, limits: ArchiveLimits = ArchiveLimits(),
) -> int:
    if not isinstance(handoff, Handoff):
        raise TypeError("expected a Handoff")
    state = handoff.state
    newline = state.newline
    norm = state.normalizer.stats
    header = {
        "kind": "handoff",
        "version": 1,
        "unicode": handoff.unicode_version,
        "config": handoff.config.as_dict(),
        "capture": {
            "seen": state.capture_size,
            "classified": state.ledger_input,
            "hash": state.capture_hash.as_dict(),
        },
        "target": {
            "committed": state.ledger_output,
            "hash": state.target_hash.as_dict(),
            "opened": state.encoder.opened,
            "plane": state.encoder.plane.value,
        },
        "probe": {
            "pending": state.probe_pending.hex(),
            "decision": None if state.decision is None else pack_decision(state.decision),
        },
        "decoder": {
            "pending": state.decoder_pending.hex(),
            "plane": state.decoder_plane.value,
        },
        "newlines": {
            "pending": None if newline.pending is None else pack_scalar(newline.pending),
            "crlf": newline.stats.crlf,
            "lone_cr": newline.stats.lone_cr,
            "lone_lf": newline.stats.lone_lf,
        },
        "normalization": {
            "received": norm.received,
            "decomposed": norm.decomposed,
            "emitted": norm.emitted,
            "flushes": norm.flushes,
            "high_water": norm.high_water,
        },
        "ledger": {
            "source_events": state.source_events,
            "output_events": state.output_events,
            "diagnostics": state.diagnostics,
        },
    }
    trace = encode_json({"atoms": [pack_scalar(atom) for atom in state.normalizer.atoms]})
    sections = ArchiveSections(encode_json(header), b"", b"", trace)
    return write_container(stream, sections, limits)


def handoff_from_sections(sections: ArchiveSections) -> Handoff:
    keys = (
        "kind", "version", "unicode", "config", "capture", "target", "probe",
        "decoder", "newlines", "normalization", "ledger",
    )
    try:
        header = decode_json(sections.metadata)
        if type(header) is not dict or header.get("kind") != "handoff":
            raise WireError("unsupported handoff kind or version")
        if sections.source or sections.target:
            raise WireError("handoff container cannot carry source or target payloads")
        body = object_fields(header, keys)
        if count(body["version"]) != 1:
            raise WireError("unsupported handoff kind or version")
        capture = object_fields(body["capture"], ("seen", "classified", "hash"))
        target = object_fields(body["target"], ("committed", "hash", "opened", "plane"))
        opened = target["opened"]
        if type(opened) is not bool:
            raise WireError("handoff target opened flag must be bool")
        probe = object_fields(body["probe"], ("pending", "decision"))
        decision = probe["decision"]
        decoder = object_fields(body["decoder"], ("pending", "plane"))
        newlines = object_fields(body["newlines"], ("pending", "crlf", "lone_cr", "lone_lf"))
        pending_newline = newlines["pending"]
        norm = object_fields(
            body["normalization"], ("received", "decomposed", "emitted", "flushes", "high_water")
        )
        ledger = object_fields(body["ledger"], ("source_events", "output_events", "diagnostics"))
        trace = object_fields(decode_json(sections.trace), ("atoms",))
        state = SessionState(
            capture_size=count(capture["seen"]),
            capture_hash=Sha256State.from_dict(capture["hash"]),
            ledger_input=count(capture["classified"]),
            ledger_output=count(target["committed"]),
            target_hash=Sha256State.from_dict(target["hash"]),
            probe_pending=hex_bytes(probe["pending"]),
            decision=None if decision is None else read_decision(decision),
            decoder_pending=hex_bytes(decoder["pending"]),
            decoder_plane=ShiftPlane(text(decoder["plane"])),
            newline=NewlineState(
                None if pending_newline is None else read_scalar(pending_newline),
                NewlineStats(
                    count(newlines["crlf"]), count(newlines["lone_cr"]), count(newlines["lone_lf"])
                ),
            ),
            normalizer=NormalizerState(
                tuple(read_scalar(atom) for atom in sequence(trace["atoms"])),
                NormalizationStats(
                    count(norm["received"]), count(norm["decomposed"]), count(norm["emitted"]),
                    count(norm["flushes"]), count(norm["high_water"]),
                ),
            ),
            encoder=TargetState(
                count(target["committed"]), ShiftPlane(text(target["plane"])), opened, False
            ),
            source_events=count(ledger["source_events"]),
            output_events=count(ledger["output_events"]),
            diagnostics=count(ledger["diagnostics"]),
        )
        return Handoff(SessionConfig.from_dict(body["config"]), state, text(body["unicode"]))
    except WireError:
        raise
    except (TypeError, ValueError) as error:
        raise WireError(f"invalid handoff journal: {error}") from error


def read_handoff(stream: BinaryIO, *, limits: ArchiveLimits = ArchiveLimits()) -> Handoff:
    return handoff_from_sections(read_container(stream, limits))


def read_journal(stream: BinaryIO, *, limits: ArchiveLimits = ArchiveLimits()) -> Pause | Handoff:
    """Read either journal kind; legal replay pauses remain resumable."""
    sections = read_container(stream, limits)
    body = decode_json(sections.metadata)
    kind = body.get("kind") if type(body) is dict else None
    if kind == "replay":
        return pause_from_sections(sections)
    if kind == "handoff":
        return handoff_from_sections(sections)
    raise WireError("unsupported journal kind")
