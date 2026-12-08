from hashlib import sha256
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from glyphferry import (
    ByteRange, Encoding, InputProfile, NewlineMode, OutputProfile, Session, SessionConfig,
    transcode,
)
from glyphferry.session.engine import SourceDecodingError
from glyphferry.decoder.shiftlog import ShiftPlane
from glyphferry.session.handoff import (
    Handoff, HandoffSession, read_handoff, read_journal, write_handoff,
)
from glyphferry.session.hashstate import PortableSha256, Sha256State
from glyphferry.session.journal import Pause, ReplayableSession, read_pause, write_pause
from glyphferry.session.recovery import (
    FileRecovery, HandoffRecovery, RecoveryError, load_recovery_journal, publish_handoff,
    publish_pause,
)
from glyphferry.session.wire import WireError


def run_fields(result):
    return (result.decision, result.source_sha256, result.target_sha256, result.counters)


class PortableHashTests(unittest.TestCase):
    def test_matches_hashlib_across_snapshot_boundaries(self):
        data = bytes(range(256)) * 3
        hashed = PortableSha256()
        for index in range(0, len(data), 7):
            hashed.update(data[index:index + 7])
            hashed = PortableSha256(hashed.snapshot())
        self.assertEqual(hashed.hexdigest(), sha256(data).hexdigest())
        restored = PortableSha256(Sha256State.from_dict(hashed.snapshot().as_dict()))
        self.assertEqual(restored.digest(), hashed.digest())


class HandoffTests(unittest.TestCase):
    def assertRunEquivalent(self, result, expected):
        self.assertEqual(run_fields(result), run_fields(expected))
        self.assertIsNone(result.source)
        self.assertIsNone(result.target)
        self.assertIsNone(result.source_events)
        self.assertIsNone(result.output_events)

    def test_handoff_mid_initial_marker(self):
        config = SessionConfig()
        content = bytes.fromhex("efbbbf") + "A😀".encode()
        target = BytesIO()
        live = HandoffSession(config, target=target)
        live.feed(content[:2])
        handoff = live.handoff()
        self.assertEqual((handoff.input_seen, handoff.input_classified), (2, 0))
        resumed = HandoffSession.resume(handoff, target=target, existing_target=b"")
        resumed.feed(content[2:])
        result = resumed.finish()
        expected = transcode((content,), config)
        self.assertRunEquivalent(result, expected)
        self.assertEqual(target.getvalue(), expected.target)

    def test_handoff_mid_utf16_surrogate_pair(self):
        config = SessionConfig(source=InputProfile(Encoding.UTF16LE))
        content = "A😀B".encode("utf-16-le")
        target = BytesIO()
        live = HandoffSession(config, target=target)
        live.feed(content[:4])
        handoff = live.handoff()
        self.assertEqual((handoff.input_seen, handoff.input_classified), (4, 2))
        resumed = HandoffSession.resume(handoff, target=target, existing_target=b"")
        resumed.feed(content[4:])
        result = resumed.finish()
        expected = transcode((content,), config)
        self.assertRunEquivalent(result, expected)
        self.assertEqual(target.getvalue(), expected.target)

    def test_handoff_mid_shiftlog_selector(self):
        config = SessionConfig(source=InputProfile(Encoding.SHIFTLOG))
        content = bytes.fromhex("1b") + b"GAB"
        target = BytesIO()
        live = HandoffSession(config, target=target)
        live.feed(content[:1])
        handoff = live.handoff()
        self.assertEqual(handoff.state.decoder_pending, bytes.fromhex("1b"))
        resumed = HandoffSession.resume(handoff, target=target, existing_target=b"")
        resumed.feed(content[1:])
        self.assertRunEquivalent(resumed.finish(), transcode((content,), config))
        self.assertEqual(target.getvalue(), "αβ".encode())

    def test_handoff_mid_normalization_unit(self):
        config = SessionConfig()
        content = "e\u0301x".encode()
        target = BytesIO()
        live = HandoffSession(config, target=target)
        live.feed("e".encode())
        handoff = live.handoff()
        self.assertEqual(handoff.state.normalizer.atoms[0].origins, (ByteRange(0, 1),))
        resumed = HandoffSession.resume(handoff, target=target, existing_target=b"")
        resumed.feed("\u0301x".encode())
        result = resumed.finish()
        expected = transcode((content,), config)
        self.assertRunEquivalent(result, expected)
        self.assertEqual(target.getvalue(), "éx".encode())

    def test_handoff_keeps_shiftlog_target_plane(self):
        config = SessionConfig(target=OutputProfile(Encoding.SHIFTLOG))
        content = "αβγ".encode()
        target = BytesIO()
        live = HandoffSession(config, target=target)
        live.feed("αβ".encode())
        self.assertEqual(target.getvalue(), bytes.fromhex("1b4741"))
        handoff = live.handoff()
        self.assertIs(handoff.state.encoder.plane, ShiftPlane.GREEK)
        resumed = HandoffSession.resume(
            handoff, target=target, existing_target=target.getvalue()
        )
        resumed.feed("γ".encode())
        result = resumed.finish()
        expected = transcode((content,), config)
        self.assertRunEquivalent(result, expected)
        self.assertEqual(target.getvalue(), bytes.fromhex("1b474142431b41"))

    def test_handoff_mid_newline_pair(self):
        config = SessionConfig(newline=NewlineMode.LF)
        live = HandoffSession(config)
        live.feed(b"A\r")
        handoff = live.handoff()
        self.assertEqual(handoff.state.newline.pending.origins, (ByteRange(1, 2),))
        resumed = HandoffSession.resume(handoff)
        resumed.feed(b"\nB")
        result = resumed.finish()
        expected = transcode((b"A\r\nB",), config)
        self.assertRunEquivalent(result, expected)
        self.assertEqual(result.counters.newlines.crlf, 1)

    def test_handoff_wire_roundtrip_and_journal_dispatch(self):
        config = SessionConfig(target=OutputProfile(Encoding.SHIFTLOG))
        session = HandoffSession(config, target=BytesIO())
        session.feed("αe".encode())
        handoff = session.handoff()
        buffer = BytesIO()
        write_handoff(buffer, handoff)
        frozen = buffer.getvalue()
        self.assertEqual(read_handoff(BytesIO(frozen)), handoff)
        self.assertEqual(read_journal(BytesIO(frozen)), handoff)
        replay = ReplayableSession(config)
        replay.feed(b"ab")
        pause_buffer = BytesIO()
        write_pause(pause_buffer, replay.pause())
        self.assertEqual(read_journal(BytesIO(pause_buffer.getvalue())), replay.pause())
        with self.assertRaisesRegex(WireError, "pause kind"):
            read_pause(BytesIO(frozen))
        with self.assertRaisesRegex(WireError, "handoff kind"):
            read_handoff(BytesIO(pause_buffer.getvalue()))
        for bad in (frozen[:-1], frozen + b"x", frozen[:-1] + bytes([frozen[-1] ^ 1])):
            with self.assertRaises(WireError):
                read_handoff(BytesIO(bad))

    def test_resume_validates_config_and_visible_prefix(self):
        config = SessionConfig()
        target = BytesIO()
        live = HandoffSession(config, target=target)
        live.feed(b"AB")
        handoff = live.handoff()
        committed = target.getvalue()
        self.assertEqual(committed, b"A")
        with self.assertRaisesRegex(WireError, "does not match"):
            HandoffSession.resume(handoff, target=BytesIO(), existing_target=b"X")
        with self.assertRaisesRegex(WireError, "wrong extent"):
            HandoffSession.resume(handoff, target=BytesIO(), existing_target=b"AB")
        with self.assertRaises(ValueError):
            HandoffSession.resume(handoff, target=BytesIO())
        with self.assertRaises(ValueError):
            HandoffSession.resume(handoff, existing_target=committed)
        other = SessionConfig(source=InputProfile(Encoding.SHIFTLOG))
        with self.assertRaisesRegex(ValueError, "differs"):
            HandoffSession.resume(handoff, config=other)
        forged = Handoff(config, handoff.state, unicode_version="0.0.0")
        with self.assertRaisesRegex(WireError, "Unicode"):
            HandoffSession.resume(forged)
        resumed = HandoffSession.resume(
            handoff, target=target, existing_target=committed, config=config
        )
        resumed.feed(b"C")
        self.assertRunEquivalent(resumed.finish(), transcode((b"ABC",), config))
        self.assertEqual(target.getvalue(), b"ABC")

    def test_resumed_run_keeps_physical_coordinates(self):
        live = HandoffSession()
        live.feed(b"AB")
        handoff = live.handoff()
        # The last starter is still inside the normalization unit.
        self.assertEqual(
            (handoff.input_seen, handoff.input_classified, handoff.target_committed), (2, 2, 1)
        )
        resumed = HandoffSession.resume(handoff)
        progress = resumed.progress
        self.assertEqual(
            (progress.input_seen, progress.input_classified, progress.output_committed), (2, 2, 1)
        )
        with self.assertRaises(SourceDecodingError) as raised:
            resumed.feed(b"\xff")
        self.assertEqual(raised.exception.event.extent, ByteRange(2, 3))

    def test_handoff_size_tracks_pending_state_not_consumed_input(self):
        config = SessionConfig()
        consumed = HandoffSession(config)
        consumed.feed(b"x" * (1 << 16))
        replay = ReplayableSession(config)
        replay.feed(b"x" * (1 << 16))
        handoff_buffer, pause_buffer = BytesIO(), BytesIO()
        write_handoff(handoff_buffer, consumed.handoff())
        write_pause(pause_buffer, replay.pause())
        self.assertLess(len(handoff_buffer.getvalue()), 4096)
        self.assertGreater(len(pause_buffer.getvalue()), 1 << 16)
        pending = HandoffSession(config)
        pending.feed("e".encode() + "\u0301".encode() * 40)
        grown = BytesIO()
        write_handoff(grown, pending.handoff())
        self.assertGreater(len(grown.getvalue()), len(handoff_buffer.getvalue()))

    def test_empty_handoff_then_finish(self):
        config = SessionConfig()
        resumed = HandoffSession.resume(HandoffSession(config).handoff())
        self.assertRunEquivalent(resumed.finish(), transcode((), config))

    def test_handoff_requires_active_portable_session(self):
        session = HandoffSession()
        session.finish()
        with self.assertRaisesRegex(ValueError, "active"):
            session.handoff()
        run = Session()
        run.feed(b"ab")
        with self.assertRaisesRegex(ValueError, "portable"):
            run.snapshot()

    def test_handoff_file_recovery_chain_and_dirty_tail(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target.bin"
            first = root / "first.gfj"
            second = root / "second.gfj"
            content = bytes.fromhex("fffe") + "αβγδ".encode("utf-16-le")
            config = SessionConfig(target=OutputProfile(Encoding.SHIFTLOG))
            with target.open("wb") as out:
                session = HandoffSession(config, target=out)
                session.feed(content[:7])
                receipt = publish_handoff(first, session.handoff())
            with target.open("ab") as out:
                out.write(b"?")
            with self.assertRaisesRegex(RecoveryError, "beyond committed"):
                HandoffRecovery(first, target, expected=receipt, config=config)
            with self.assertRaises(RecoveryError):
                HandoffRecovery(first, target, expected=receipt, config=SessionConfig())
            target.write_bytes(target.read_bytes()[:-1])
            with HandoffRecovery(first, target, expected=receipt, config=config) as recovery:
                recovery.feed(content[7:9])
                chained = recovery.handoff_to(second)
            with HandoffRecovery(second, target, expected=chained) as recovery:
                recovery.feed(content[9:])
                result = recovery.finish()
            expected_result = transcode((content,), config)
            self.assertEqual(target.read_bytes(), expected_result.target)
            self.assertRunEquivalent(result, expected_result)
            journal, _ = load_recovery_journal(first, expected=receipt)
            self.assertIsInstance(journal, Handoff)

    def test_replay_pause_remains_resumable(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target.bin"
            journal = root / "pause.gfj"
            with target.open("wb") as out:
                session = ReplayableSession(target=out)
                session.feed(b"AB")
                receipt = publish_pause(journal, session.pause())
            loaded, _ = load_recovery_journal(journal, expected=receipt)
            self.assertIsInstance(loaded, Pause)
            with FileRecovery(journal, target, expected=receipt) as recovery:
                recovery.feed(b"C")
                result = recovery.finish()
            self.assertEqual(result.target, b"ABC")
            self.assertEqual(target.read_bytes(), b"ABC")
