"""Tests for source byte-interval correction deltas attached to archives."""

from hashlib import sha256
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from glyphferry import (
    ByteRange,
    Correction,
    CorrectionError,
    Encoding,
    InputProfile,
    OutputProfile,
    SessionConfig,
    transcode,
)
from glyphferry.session.archive import (
    Archive,
    load_archive,
    read_archive,
    save_archive,
    write_archive,
)
from glyphferry.session.audit import audit_archive
from glyphferry.session.correction import (
    CorrectionLimits,
    apply_correction,
    audit_correction,
    build_correction,
    correct_archive,
    install_correction,
    load_correction,
    load_corrected,
    publish_correction,
    read_corrected_archive,
    read_correction,
    save_correction,
    write_correction,
)
from glyphferry.session.delta import (
    CorrectionDelta,
    write_delta,
    read_delta,
    apply_delta,
    make_correction,
)
from glyphferry.session.wire import WireError
from glyphferry.session.verify_stream import verify_target_stream


def archive_bytes(archive: Archive) -> bytes:
    buffer = BytesIO()
    write_archive(buffer, archive)
    return buffer.getvalue()


def delta_bytes(correction: Correction, limits: CorrectionLimits | None = None) -> bytes:
    buffer = BytesIO()
    write_correction(buffer, correction, limits=limits or CorrectionLimits())
    return buffer.getvalue()


class CorrectionTests(unittest.TestCase):
    def test_normalization_spillover_roundtrip_and_corrected_coordinates(self):
        # e + combining acute (U+0301) is one NFC atom spanning the whole
        # three-byte interval; correcting its first byte changes the composed
        # character even though the combining mark lies outside the interval.
        source = b"e\xcc\x81"
        config = SessionConfig()
        archive = Archive(config, transcode((source,), config))
        self.assertEqual(archive.result.target, b"\xc3\xa9")  # é

        delta = build_correction(archive, 0, 1, b"a", reason="fix vowel")
        raw = delta_bytes(delta)
        self.assertEqual(read_correction(BytesIO(raw)), delta)
        # The frame is deterministic and the delta vocabulary aliases work.
        self.assertEqual(delta_bytes(read_delta(BytesIO(raw))), raw)
        self.assertIs(CorrectionDelta, Correction)
        self.assertEqual(
            make_correction(archive, 0, 1, b"a", reason="fix vowel"), delta
        )

        base_raw = archive_bytes(archive)
        corrected = read_corrected_archive(BytesIO(base_raw), BytesIO(raw))
        expected_source = b"a\xcc\x81"
        self.assertEqual(corrected.result.source, expected_source)
        self.assertEqual(corrected.result, transcode((expected_source,), config))
        self.assertEqual(corrected.result.target, b"\xc3\xa1")  # á
        audit = audit_archive(corrected, cuts=(1,) * 8)
        self.assertTrue(audit.ok, audit.issues)

        index = corrected.index()
        self.assertEqual(index.from_output(ByteRange(0, 2)).origins, (ByteRange(0, 3),))
        self.assertEqual(index.from_source(ByteRange(0, 1)).outputs, (ByteRange(0, 2),))
        explorer = corrected.result.explorer()
        self.assertEqual(explorer.source_at(ByteRange(0, 1)).window.data, b"a")
        self.assertEqual(explorer.output_at(ByteRange(0, 2)).window.data, b"\xc3\xa1")

        checked = verify_target_stream(
            corrected, BytesIO(corrected.result.target or b""), block_size=1
        )
        self.assertTrue(checked.equal)
        tampered = (corrected.result.target or b"")[:-1] + b"Z"
        checked_bad = verify_target_stream(corrected, BytesIO(tampered), block_size=1)
        self.assertFalse(checked_bad.equal)
        self.assertEqual(checked_bad.difference.span, ByteRange(1, 2))

        # The base archive itself is untouched and still audits at old coords.
        self.assertTrue(audit_archive(archive, cuts=(1,) * 8).ok)
        self.assertEqual(archive.result.target, b"\xc3\xa9")

    def test_length_change_recomputes_shiftlog_state_outside_interval(self):
        config = SessionConfig(target=OutputProfile(Encoding.SHIFTLOG))
        source = b"A\xce\xb1"  # ASCII A followed by UTF-8 alpha
        archive = Archive(config, transcode((source,), config))
        self.assertEqual(archive.result.target, bytes.fromhex("411b47411b41"))

        # Replace the one-byte leading ASCII interval with a two-byte alpha:
        # length grows by one and the ShiftLog plane/selector layout moves.
        delta = build_correction(archive, 0, 1, "α".encode("utf-8"))
        corrected = apply_delta(archive, delta)
        new_source = b"\xce\xb1\xce\xb1"  # alpha + alpha
        self.assertEqual(corrected.result.source, new_source)
        self.assertEqual(corrected.result.target, bytes.fromhex("1b4741411b41"))
        self.assertEqual(corrected.result, transcode((new_source,), config))
        audit = audit_correction(archive, delta, cuts=(1,) * 16)
        self.assertTrue(audit.ok, audit.issues)

        index = corrected.index()
        # Shift/terminator control bytes carry no source origins.
        self.assertEqual(index.from_output(ByteRange(0, 2)).origins, ())
        # Each corrected Greek atom points at its own corrected source span.
        self.assertEqual(index.from_output(ByteRange(2, 3)).origins, (ByteRange(0, 2),))
        self.assertEqual(index.from_output(ByteRange(3, 4)).origins, (ByteRange(2, 4),))
        self.assertEqual(index.from_source(ByteRange(0, 2)).outputs, (ByteRange(2, 3),))
        self.assertEqual(index.from_source(ByteRange(2, 4)).outputs, (ByteRange(3, 4),))

        # Bidirectional explorer windows agree in corrected global coordinates.
        explorer = corrected.result.explorer()
        explained_source = explorer.source_at(ByteRange(0, 2))
        self.assertEqual(explained_source.window.data, b"\xce\xb1")
        self.assertEqual([window.data for window in explained_source.outputs], [b"A"])
        explained_output = explorer.output_at(ByteRange(2, 3))
        self.assertEqual(explained_output.window.data, b"A")
        self.assertEqual([window.data for window in explained_output.inputs], [b"\xce\xb1"])

        # The old baseline coordinates still describe the uncorrected archive.
        base_index = archive.index()
        self.assertEqual(base_index.from_source(ByteRange(1, 3)).outputs, (ByteRange(3, 4),))

        # High-level facade exposes the same corrected readback.
        log = load_corrected(archive, delta)
        self.assertEqual(log.archive, corrected)
        self.assertEqual(log.read_source(ByteRange(2, 4)), b"\xce\xb1")
        self.assertEqual(log.read_target(ByteRange(0, 6)), bytes.fromhex("1b4741411b41"))
        self.assertTrue(log.audit(cuts=(1,) * 16).ok)

    def test_insertion_and_deletion_change_length_both_ways(self):
        config = SessionConfig()
        archive = Archive(config, transcode((b"ac",), config))

        inserted = build_correction(archive, 1, 1, b"b")  # zero-length interval
        self.assertEqual(inserted.original, b"")
        grown = apply_correction(archive, inserted)
        self.assertEqual(grown.result.source, b"abc")
        self.assertEqual(grown.result, transcode((b"abc",), config))

        abc = Archive(config, transcode((b"abc",), config))
        deleted = build_correction(abc, 1, 2, b"")  # empty replacement
        self.assertEqual(deleted.replacement, b"")
        shrunk = apply_correction(abc, deleted)
        self.assertEqual(shrunk.result.source, b"ac")
        self.assertEqual(shrunk.result, transcode((b"ac",), config))

        # Empty delta frame sections survive a wire round trip.
        self.assertEqual(read_correction(BytesIO(delta_bytes(inserted))), inserted)
        self.assertEqual(read_correction(BytesIO(delta_bytes(deleted))), deleted)

    def test_delta_rejects_different_baseline(self):
        config = SessionConfig()
        base_a = Archive(config, transcode((b"hello world",), config))
        base_b = Archive(config, transcode((b"goodbye !!",), config))
        delta = build_correction(base_a, 0, 1, b"H")
        raw = delta_bytes(delta)
        base_a_raw = archive_bytes(base_a)
        base_b_raw = archive_bytes(base_b)

        # Object-level installation onto another source baseline is rejected.
        with self.assertRaises(CorrectionError) as raised:
            apply_correction(base_b, delta)
        self.assertIsInstance(raised.exception, WireError)
        with self.assertRaisesRegex(CorrectionError, "different baseline"):
            apply_delta(base_b, read_delta(BytesIO(raw)))

        # Stream/path pair installation fingerprints the physical base bytes.
        with self.assertRaises(CorrectionError):
            read_corrected_archive(BytesIO(base_b_raw), BytesIO(raw))
        with self.assertRaises(CorrectionError):
            load_corrected(BytesIO(base_b_raw), BytesIO(raw))

        # A same-baseline round-tripped archive is the same baseline.
        same = read_archive(BytesIO(base_a_raw))
        installed = read_corrected_archive(BytesIO(base_a_raw), BytesIO(raw))
        self.assertEqual(installed.result, apply_correction(same, delta).result)

        # Same source but a different profile is a different archived baseline.
        other_config = SessionConfig(target=OutputProfile(Encoding.UTF16BE, preamble=True))
        variant = Archive(other_config, transcode((b"hello world",), other_config))
        with self.assertRaises(CorrectionError):
            apply_correction(variant, delta)

    def test_truncated_corrupt_and_trailing_deltas_are_rejected(self):
        archive = Archive(SessionConfig(), transcode((b"abcdef",), SessionConfig()))
        raw = delta_bytes(build_correction(archive, 2, 4, b"XY"))

        for bad in (b"", raw[:1], raw[:7], raw[:8], raw[:9], raw[:-1], raw[:-41], raw[:-50]):
            with self.subTest(length=len(bad)):
                with self.assertRaises(WireError):
                    read_correction(BytesIO(bad))

        corruptions = [
            raw[:20] + bytes([raw[20] ^ 0xFF]) + raw[21:],
            raw[:120] + bytes([raw[120] ^ 0x01]) + raw[121:],
            raw[:-1] + bytes([raw[-1] ^ 0xFF]),
            raw + b"x",
        ]
        for bad in corruptions:
            with self.subTest(kind="corruption"):
                with self.assertRaises(WireError):
                    read_correction(BytesIO(bad))

        # An archive container is not a delta and vice versa.
        with self.assertRaises(WireError):
            read_correction(BytesIO(archive_bytes(archive)))
        with self.assertRaises(WireError):
            read_archive(BytesIO(raw))

        # A file with a corrupted delta is rejected through the path API too.
        with TemporaryDirectory() as directory:
            path = Path(directory) / "broken.gfd"
            path.write_bytes(raw[:-2])
            with self.assertRaises(WireError):
                load_correction(path)

    def test_file_sidecar_workflow_receipt_and_untouched_base(self):
        config = SessionConfig()  # default NFC normalization
        source = b"cafe\xcc\x81"  # "cafe" + combining acute -> café
        archive = Archive(config, transcode((source,), config))
        delta = build_correction(archive, 0, 1, b"C", reason="capitalize")

        with TemporaryDirectory() as directory:
            root = Path(directory)
            base_path = root / "log.gfa"
            delta_path = root / "log.gfdelta"
            corrected_path = root / "log.corrected.gfa"

            base_size = save_archive(base_path, archive)
            receipt = publish_correction(delta_path, delta)
            self.assertEqual(receipt.size, delta_path.stat().st_size)
            self.assertEqual(receipt.sha256, sha256(delta_path.read_bytes()).hexdigest())
            self.assertEqual(load_correction(delta_path), delta)
            self.assertEqual(save_correction(root / "again.gfd", delta), receipt.size)

            base_before = base_path.read_bytes()
            log = load_corrected(base_path, delta_path)
            self.assertTrue(log.audit(cuts=(1,) * 32).ok)
            self.assertEqual(
                log.archive.result,
                correct_archive(archive, 0, 1, b"C").result,
            )

            installed_size = install_correction(base_path, delta_path, corrected_path)
            self.assertEqual(installed_size, corrected_path.stat().st_size)
            published = load_archive(corrected_path)
            self.assertEqual(
                published.result,
                apply_correction(load_archive(base_path), load_correction(delta_path)).result,
            )
            self.assertTrue(audit_archive(published, cuts=(1,) * 32).ok)

            # The original archive body is byte-for-byte intact and readable.
            self.assertEqual(base_path.read_bytes(), base_before)
            self.assertEqual(base_path.read_bytes(), archive_bytes(archive))
            self.assertTrue(audit_archive(load_archive(base_path), cuts=(1,) * 32).ok)

            # Installing onto a different base file fails and writes nothing.
            other = root / "other.gfa"
            save_archive(other, Archive(config, transcode((b"totally different",), config)))
            with self.assertRaises(CorrectionError):
                install_correction(other, delta_path, root / "should-not-exist.gfa")
            self.assertFalse((root / "should-not-exist.gfa").exists())

    def test_utf8_only_and_replacement_validation(self):
        utf8_archive = Archive(SessionConfig(), transcode((b"abc",), SessionConfig()))
        with self.assertRaisesRegex(CorrectionError, "UTF-8"):
            build_correction(utf8_archive, 0, 1, b"\xff")
        with self.assertRaisesRegex(CorrectionError, "outside"):
            build_correction(utf8_archive, 0, 9, b"x")
        with self.assertRaises((TypeError, CorrectionError)):
            build_correction(utf8_archive, 1, 0, b"x")

        utf16_config = SessionConfig(source=InputProfile(Encoding.UTF16LE))
        utf16_archive = Archive(
            utf16_config, transcode((b"\xff\xfeA\x00",), utf16_config)
        )
        with self.assertRaisesRegex(CorrectionError, "UTF-8"):
            build_correction(utf16_archive, 2, 3, b"B")

        shift_config = SessionConfig(source=InputProfile(Encoding.SHIFTLOG))
        shift_archive = Archive(shift_config, transcode((b"\x1bGA",), shift_config))
        with self.assertRaisesRegex(CorrectionError, "UTF-8"):
            build_correction(shift_archive, 2, 3, b"A")

        # Direct record construction enforces the same invariants.
        with self.assertRaises(CorrectionError):
            Correction(
                sha256(b"a").hexdigest(), sha256(b"a").hexdigest(),
                0, 1, b"e", b"\xff",
            )

    def test_delta_never_stores_unchanged_bodies(self):
        unchanged = b"GLYPH-UNCHANGED-BODY-" * 64  # 1280 bytes, present in source and target
        source = b"X" + unchanged + b"e\xcc\x81"
        config = SessionConfig()
        archive = Archive(config, transcode((source,), config))
        delta = build_correction(archive, 0, 1, b"Y")
        raw = delta_bytes(delta, CorrectionLimits(metadata=1 << 20, interval=1 << 20,
                                                 replacement=1 << 20))
        base_raw = archive_bytes(archive)

        # The long unchanged run occurs in neither delta section nor framing.
        self.assertNotIn(unchanged, raw)
        self.assertNotIn(unchanged[:64], raw)
        # The delta is a small patch record, far smaller than the full archive.
        self.assertLess(len(raw), 4096)
        self.assertLess(len(raw), len(base_raw) // 8)
        # Only the touched interval pre-image and replacement are carried.
        loaded = read_correction(BytesIO(raw))
        self.assertEqual(loaded.original, b"X")
        self.assertEqual(loaded.replacement, b"Y")
        # Installation reproduces exactly the full corrected re-transcode.
        corrected = apply_correction(archive, loaded)
        self.assertEqual(corrected.result.source, b"Y" + unchanged + b"e\xcc\x81")
        self.assertEqual(
            corrected.result,
            transcode((b"Y" + unchanged + b"e\xcc\x81",), config),
        )

    def test_corrections_chain_through_derived_archives(self):
        config = SessionConfig()
        first = Archive(config, transcode((b"abc",), config))
        delta_one = build_correction(first, 0, 1, b"X")
        after_one = apply_correction(first, delta_one)
        self.assertEqual(after_one.result.source, b"Xbc")

        # A second correction is authored against the corrected global view.
        delta_two = build_correction(after_one, 1, 2, b"Y")
        after_two = apply_correction(after_one, delta_two)
        self.assertEqual(after_two.result.source, b"XYc")
        self.assertEqual(after_two.result, transcode((b"XYc",), config))
        self.assertTrue(audit_archive(after_two, cuts=(1,) * 8).ok)

        # The second delta is bound to the first corrected baseline, not the
        # original archive, so installing it on the original must be rejected.
        with self.assertRaises(CorrectionError):
            apply_correction(first, delta_two)
        # And the first delta cannot be installed onto the twice-corrected view.
        with self.assertRaises(CorrectionError):
            apply_correction(after_two, delta_one)

    def test_archive_methods_and_top_level_api(self):
        archive = Archive(SessionConfig(), transcode((b"e\xcc\x81",), SessionConfig()))
        delta = archive.correction_delta(0, 1, b"a")
        self.assertIsInstance(delta, Correction)
        corrected = archive.correct(0, 1, b"a")
        self.assertEqual(corrected.result.target, b"\xc3\xa1")
        self.assertEqual(
            corrected.result,
            apply_correction(
                archive, read_correction(BytesIO(delta_bytes(delta)))
            ).result,
        )

    def test_byterange_and_keyword_call_shapes_and_alias_paths(self):
        from glyphferry.correction import build_correction as top_build
        from glyphferry.session.corrections import write_correction as plural_write
        from glyphferry.session.delta import Delta, Patch, apply_patch, open_corrected

        config = SessionConfig()
        archive = Archive(config, transcode((b"e\xcc\x81",), config))

        # ByteRange as the interval argument.
        via_range = build_correction(archive, ByteRange(0, 1), b"a")
        via_ints = build_correction(archive, 0, 1, b"a")
        self.assertEqual(via_range, via_ints)

        # Keyword forms.
        via_kw = build_correction(archive, start=0, end=1, replacement=b"a")
        via_span_kw = build_correction(archive, span=ByteRange(0, 1), new_bytes=b"a")
        self.assertEqual(via_kw, via_ints)
        self.assertEqual(via_span_kw, via_ints)

        # One-shot with a ByteRange and patch/delta aliases.
        self.assertEqual(
            correct_archive(archive, ByteRange(0, 1), b"a").result,
            apply_patch(archive, via_range).result,
        )
        self.assertIs(Delta, Correction)
        self.assertIs(Patch, Correction)

        # Alias module paths carry the wire API.
        raw = delta_bytes(via_range)
        buf = BytesIO()
        self.assertEqual(plural_write(buf, via_range), len(raw))
        self.assertEqual(top_build(archive, ByteRange(0, 1), b"a"), via_ints)
        log = open_corrected(archive, via_range)
        self.assertEqual(log.archive.result.target, b"\xc3\xa1")

        # Parser errors are TypeErrors rather than silently misbehaving.
        with self.assertRaises(TypeError):
            build_correction(archive, ByteRange(0, 1))
        with self.assertRaises(TypeError):
            build_correction(archive, 0)
        with self.assertRaises(TypeError):
            build_correction(archive, "nope", 1, b"x")


if __name__ == "__main__":
    unittest.main()
