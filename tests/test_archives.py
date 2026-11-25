from hashlib import sha256
from io import BytesIO, StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from glyphferry import ByteRange, Encoding, OutputProfile, SessionConfig, transcode
from glyphferry.input.layout import read_layout, write_layout
from glyphferry.input.records import Record, RecordLayout
from glyphferry.input.seekable import SeekableRecords
from glyphferry.input.survey import survey
from glyphferry.session.archive import Archive, load_archive, read_archive, save_archive, write_archive
from glyphferry.session.audit import audit_archive
from glyphferry.session.batch import transcode_records
from glyphferry.session.journal import ReplayableSession, read_pause, write_pause
from glyphferry.session.package import PackageReader, write_package
from glyphferry.session.publication import PublicationOptions, publish_target, verify_publication
from glyphferry.session.recordfiles import PackageOptions, publish_records, verify_records
from glyphferry.session.recovery import FileRecovery, RecoveryError, publish_pause
from glyphferry.session.relay import RelayManifest, RelayReceiver, RelaySender, deliver
from glyphferry.session.verify_stream import verify_target_stream
from glyphferry.session.wire import WireError


class ArchiveTests(unittest.TestCase):
    def test_roundtrip_and_independent_readback(self):
        config = SessionConfig(target=OutputProfile(Encoding.UTF16BE, preamble=True))
        archive = Archive(config, transcode((b"X", "e\u0301😀".encode()), config))
        buf = BytesIO()
        count = write_archive(buf, archive)
        frozen = buf.getvalue()
        self.assertEqual(count, len(frozen))
        found = read_archive(BytesIO(frozen))
        self.assertEqual(found, archive)
        self.assertTrue(audit_archive(found, cuts=[1] * 10).ok)
        actual = found.result.target[:-1] + b"Z"
        checked = verify_target_stream(found, BytesIO(actual), block_size=1)
        self.assertFalse(checked.equal)
        self.assertEqual(checked.difference.span, ByteRange(len(actual) - 1, len(actual)))
        self.assertIsNotNone(checked.expected_relation)
        for bad in (frozen[:-1], frozen + b"x", frozen[:-1] + bytes([frozen[-1] ^ 1])):
            with self.assertRaises(WireError):
                read_archive(BytesIO(bad))

    def test_pause_with_unfinished_utf16_and_stateful_target(self):
        content = bytes.fromhex("fffe") + "αβγ".encode("utf-16-le")
        config = SessionConfig(target=OutputProfile(Encoding.SHIFTLOG))
        target = BytesIO()
        live = ReplayableSession(config, target=target)
        live.feed(content[:7])
        pause = live.pause()
        self.assertEqual(target.getvalue(), bytes.fromhex("1b4741"))
        buffer = BytesIO()
        write_pause(buffer, pause)
        decoded = read_pause(BytesIO(buffer.getvalue()))
        self.assertEqual(decoded, pause)
        with self.assertRaisesRegex(WireError, "does not match"):
            ReplayableSession.resume(decoded, target=target, existing_target=b"bad")
        resumed = ReplayableSession.resume(decoded, target=target, existing_target=target.getvalue())
        resumed.feed(content[7:])
        result = resumed.finish()
        self.assertEqual(result, transcode((content,), config))
        self.assertEqual(target.getvalue(), bytes.fromhex("1b474142431b41"))

    def test_pause_file_recovery_rejects_dirty_tail(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target.bin"
            journal = root / "pause.gfj"
            with target.open("wb") as out:
                session = ReplayableSession(target=out)
                session.feed(b"AB")
                receipt = publish_pause(journal, session.pause())
            with target.open("ab") as out:
                out.write(b"?")
            with self.assertRaisesRegex(RecoveryError, "beyond committed"):
                FileRecovery(journal, target, expected=receipt)
            self.assertEqual(target.read_bytes(), b"A?")
            target.write_bytes(b"A")
            with FileRecovery(journal, target, expected=receipt) as recovery:
                recovery.feed(b"C")
                result = recovery.finish()
            self.assertEqual(result.target, b"ABC")
            self.assertEqual(target.read_bytes(), b"ABC")

    def test_file_publication_and_no_clobber(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "out"
            receipt = publish_target(BytesIO(b"ABC"), target, options=PublicationOptions(memory_limit=1))
            self.assertEqual(verify_publication(receipt).sha256, sha256(b"ABC").hexdigest())
            with self.assertRaises(FileExistsError):
                publish_target(BytesIO(b"DEF"), target)
            self.assertEqual(target.read_bytes(), b"ABC")
            archive = Archive(SessionConfig(), transcode((b"ABC",)))
            path = root / "frozen"
            save_archive(path, archive)
            self.assertEqual(load_archive(path), archive)

    def test_package_gap_random_access_and_disk_replay(self):
        left = b"X"
        bad = b"\xff"
        right = "β".encode("utf-16-be")
        raw = left + bad + right
        layout = RecordLayout((
            Record("one", ByteRange(0, 1), source_sha256=sha256(left).hexdigest()),
            Record("bad", ByteRange(1, 2)),
            Record("two", ByteRange(2, 4), Encoding.UTF16BE),
        ))
        meta = StringIO()
        write_layout(meta, layout)
        self.assertEqual(read_layout(StringIO(meta.getvalue())), layout)
        self.assertEqual(SeekableRecords(BytesIO(raw), layout).read("two").payload, right)
        items = tuple(transcode_records(BytesIO(raw), layout, continue_on_error=True, block_size=1))
        box = BytesIO()
        write_package(box, items)
        reader = PackageReader(BytesIO(box.getvalue()))
        self.assertEqual(reader.read_target(ByteRange(0, 3)), b"X" + "β".encode())
        relation = reader.build_index().from_source(ByteRange(0, 4))
        self.assertEqual(relation.uncovered, (ByteRange(1, 2),))
        with self.assertRaisesRegex(WireError, "failed conversion"):
            reader.load("bad")
        with TemporaryDirectory() as directory:
            target = Path(directory) / "logs.pack"
            receipt = publish_records(
                BytesIO(raw), layout, target, options=PackageOptions(continue_on_error=True)
            )
            checked = verify_records(target, expected=receipt)
            self.assertTrue(checked.audit.verified)
            self.assertEqual(checked.audit.failure_bytes, 1)
            self.assertEqual(checked.receipt.rejected, ("bad",))

    def test_relay_resumes_at_acknowledged_block(self):
        raw = b"ABCDEFG"
        target = BytesIO()
        manifest = RelayManifest("local-sample", len(raw), sha256(raw).hexdigest(), block_size=3)
        sender = RelaySender(BytesIO(raw), manifest)
        sender.check()
        receiver = RelayReceiver(target, manifest)
        ack = receiver.accept(next(sender.blocks()))
        resumed = RelayReceiver.resume(target, manifest, BytesIO(target.getvalue()), ack)
        self.assertEqual(deliver(resumed, sender.blocks(ack)).position, len(raw))
        self.assertEqual(target.getvalue(), raw)

    def test_survey_distinguishes_clean_from_byte_order(self):
        raw = bytes.fromhex("feff0041")
        checked = survey((raw[:1], raw[1:]), (Encoding.UTF8, Encoding.UTF16BE))
        self.assertEqual(checked.clean, (Encoding.UTF16BE,))
        self.assertEqual(checked.rank()[0].marker_bytes, 2)
        self.assertEqual(checked.by_encoding(Encoding.UTF8).malformed_bytes, 2)
