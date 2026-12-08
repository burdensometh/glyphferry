from io import BytesIO
from itertools import combinations
import random
import unittest

from glyphferry import ByteRange
from glyphferry.ingest import (
    Ingestor,
    ManifestError,
    RecoveryEntry,
    RecoveryError,
    RecoveryIndex,
    TOKEN_BYTES,
    encode_token,
    ingest,
    is_token,
    manifest_bytes,
    manifest_from_bytes,
    read_manifest,
    restore_bytes,
    restore_stream,
    token_hex_value,
    verify_delivery,
    write_manifest,
)
from glyphferry.ingest.ingestor import _RecoveryShiftLogWriter


def cut_at(data, positions):
    endpoints = (0, *positions, len(data))
    return tuple(data[start:end] for start, end in zip(endpoints, endpoints[1:]))


class TokenTests(unittest.TestCase):
    def test_token_roundtrip_for_every_byte(self):
        for value in range(256):
            token = encode_token(value)
            self.assertEqual(len(token), TOKEN_BYTES)
            self.assertTrue(is_token(token))
            self.assertEqual(token_hex_value(token), value)
            for kind in (bytes, bytearray, memoryview):
                self.assertTrue(is_token(kind(token)))
                self.assertEqual(token_hex_value(kind(token)), value)

    def test_is_token_rejects_lookalikes_and_truncation(self):
        self.assertFalse(is_token(b""))
        self.assertFalse(is_token(b"\x1bR4"))
        self.assertFalse(is_token(b"\x1bX41"))
        self.assertFalse(is_token(b"\x1bR4g"))
        self.assertFalse(is_token(b"AR41"))
        self.assertFalse(is_token(b"\x1bR41", cursor=1))
        with self.assertRaises(ValueError):
            token_hex_value(b"\x1bRZZ")

    def test_token_value_bounds(self):
        with self.assertRaises(ValueError):
            encode_token(-1)
        with self.assertRaises(ValueError):
            encode_token(256)


class ShiftLogWriterTests(unittest.TestCase):
    def test_literal_escape_doubles_and_restores_plane(self):
        writer = _RecoveryShiftLogWriter()
        writer.write_scalar("α")  # switches to Greek
        writer.write_scalar("\x1b")  # must return to ASCII and double
        writer.write_scalar("β")
        writer.close()
        # ESC G 'A' (alpha), ESC A ESC ESC, ESC G 'B' (beta), ESC A
        self.assertEqual(
            bytes(writer._buf),
            b"\x1bG\x41\x1bA\x1b\x1b\x1bG\x42\x1bA",
        )

    def test_controls_keep_meaning_in_both_planes(self):
        writer = _RecoveryShiftLogWriter()
        writer.write_scalar("α")
        for char in ("\t", "\n", "\r"):
            writer.write_scalar(char)
        writer.close()
        self.assertEqual(bytes(writer._buf), b"\x1bG\x41\x09\x0a\x0d\x1bA")

    def test_token_does_not_change_plane(self):
        writer = _RecoveryShiftLogWriter()
        writer.write_scalar("α")
        plane_before = writer.plane
        writer.write_token(0xFF)
        self.assertIs(writer.plane, plane_before)
        writer.write_scalar("β")
        writer.close()
        self.assertEqual(bytes(writer._buf), b"\x1bG\x41" + encode_token(0xFF) + b"\x42\x1bA")


class IngestRoundtripTests(unittest.TestCase):
    def test_pure_ascii_is_plain_shiftlog(self):
        raw = b"Hello, GlyphFerry!\nLine two\twith tab\rCR end"
        result = ingest([raw])
        # No recovery entries means the target alone carries the text.
        self.assertEqual(result.manifest.entries, ())
        self.assertEqual(result.target, raw)
        self.assertEqual(restore_bytes(result.target, result.manifest), raw)

    def test_initial_bom_is_preserved_without_normalization(self):
        raw = "﻿é".encode("utf-8")  # BOM + precomposed e-acute
        result = ingest([raw])
        # BOM and the precomposed character are both outside ShiftLog's
        # repertoire, so each of their bytes is tokenized and recoverable.
        restored = restore_bytes(result.target, result.manifest)
        self.assertEqual(restored, raw)
        self.assertTrue(restored.startswith("﻿".encode("utf-8")))
        # A combining sequence is NOT folded into a precomposed form: the exact
        # source bytes survive, proving normalization is disabled.
        decomposed = "é".encode("utf-8")
        result2 = ingest([decomposed])
        self.assertEqual(restore_bytes(result2.target, result2.manifest), decomposed)

    def test_greek_letters_emit_readable_shiftlog(self):
        raw = "αβγ ω".encode("utf-8")
        result = ingest([raw])
        self.assertEqual(result.manifest.entries, ())
        # alpha=0x41 (A), beta=0x42 (B), gamma=0x43 (C); omega is the 24th and
        # final alphabet byte 0x58 (X).
        self.assertEqual(result.target, b"\x1bGABC\x1bA \x1bGX\x1bA")
        self.assertEqual(restore_bytes(result.target, result.manifest), raw)

    def test_literal_escape_in_text_is_faithful(self):
        # The text contains a byte sequence identical in shape to an escape and
        # also a four-byte sequence shaped exactly like a recovery token.
        lookalike_token = b"\x1bR41"
        raw = b"before " + lookalike_token + b" \x1b\x1b after"
        result = ingest([raw])
        # None of these are actual tokens: the manifest stays empty and the
        # literal bytes round trip purely through ShiftLog grammar.
        self.assertEqual(result.manifest.entries, ())
        self.assertEqual(restore_bytes(result.target, result.manifest), raw)

    def test_bad_utf8_continues_and_is_byte_exact(self):
        # 0xFF is an invalid lead; 0xE0 0x80 is an invalid continuation (E0
        # requires A0..BF) followed by a stray continuation byte; the trailing
        # 0xC3 at EOF is a truncated 2-byte lead.
        raw = b"A" + bytes([0xFF]) + b"B\n" + bytes([0xE0, 0x80]) + bytes([0xC3])
        result = ingest([raw[:3], raw[3:]])
        restored = restore_bytes(result.target, result.manifest)
        self.assertEqual(restored, raw)
        reasons = [entry.reason for entry in result.manifest.entries]
        self.assertIn("utf8-invalid-continuation", reasons)
        self.assertIn("utf8-invalid-lead", reasons)
        truncated = [entry for entry in result.manifest.entries
                     if entry.reason == "utf8-truncated"]
        self.assertEqual(len(truncated), 1)
        self.assertEqual(truncated[0].extent, ByteRange(6, 7))
        self.assertEqual(truncated[0].tokens, 1)

    def test_unrepresentable_scalar_is_tokenized_per_byte(self):
        raw = "中A".encode("utf-8")  # 3 UTF-8 bytes, none valid ShiftLog text
        result = ingest([raw])
        entry = result.manifest.entries[0]
        self.assertEqual(entry.extent, ByteRange(0, 3))
        self.assertEqual(entry.tokens, 3)
        self.assertEqual(len(entry.output), 3 * TOKEN_BYTES)
        self.assertEqual(restore_bytes(result.target, result.manifest), raw)

    def test_replacement_char_and_control_edges(self):
        raw = "�\t\n\r".encode("utf-8")
        result = ingest([raw])
        # U+FFFD itself is unrepresentable; controls pass through natively.
        self.assertEqual(restore_bytes(result.target, result.manifest), raw)

    def test_empty_input(self):
        result = ingest([b"", b""])
        self.assertEqual(result.target, b"")
        self.assertEqual(result.manifest.entries, ())
        self.assertEqual(restore_bytes(result.target, result.manifest), b"")

    def test_close_shift_switch(self):
        raw = "α".encode("utf-8")
        closed = ingest([raw])
        self.assertTrue(closed.target.endswith(b"\x1bA"))
        open_plane = ingest([raw], restore_ascii=False)
        self.assertFalse(open_plane.target.endswith(b"\x1bA"))
        self.assertEqual(
            restore_bytes(open_plane.target, open_plane.manifest), raw
        )


class ChunkingTests(unittest.TestCase):
    def _sample(self):
        return (
            "﻿αβ\n".encode("utf-8")
            + bytes([0xC3, 0x28, 0xFF, 0xF0, 0x9F, 0x98])
            + "中ωA\x1b".encode("utf-8")
            + b"\x1bR41"
        )

    def test_ingest_is_chunk_independent(self):
        raw = self._sample()
        reference = ingest((raw,))
        for first, second in combinations(range(len(raw) + 1), 2):
            with self.subTest(first=first, second=second):
                result = ingest(cut_at(raw, (first, second)))
                self.assertEqual(result.target, reference.target)
                self.assertEqual(result.manifest, reference.manifest)

    def test_restore_bytes_accepts_every_cut(self):
        raw = self._sample()
        result = ingest((raw,))

        class Chunked:
            # Blocking-handle contract: an empty read signals EOF, so empty
            # pieces are filtered rather than returned as reads.
            def __init__(self, parts):
                self._parts = [part for part in parts if part]
            def read(self, size):
                return self._parts.pop(0) if self._parts else b""

        for first, second in combinations(range(len(result.target) + 1), 2):
            with self.subTest(first=first, second=second):
                pieces = cut_at(result.target, (first, second))
                out = BytesIO()
                digest = restore_stream(Chunked(pieces), out, result.manifest)
                self.assertEqual(out.getvalue(), raw)
                self.assertEqual(digest, result.manifest.input_sha256)

    def test_one_byte_blocks_through_public_stream(self):
        raw = self._sample()
        result = ingest((bytes([b]) for b in raw))
        out = BytesIO()
        restore_stream(BytesIO(result.target), out, result.manifest, block_size=1)
        self.assertEqual(out.getvalue(), raw)

    def test_incremental_ingestor_matches_one_shot(self):
        raw = self._sample()
        one_shot = ingest((raw,))
        incremental = Ingestor()
        for index in range(0, len(raw), 3):
            incremental.feed(raw[index:index + 3])
        streamed = incremental.finish()
        self.assertEqual(streamed, one_shot)


class ManifestWireTests(unittest.TestCase):
    def test_manifest_roundtrip(self):
        result = ingest((self._data(),))
        buf = BytesIO()
        write_manifest(buf, result.manifest)
        decoded = read_manifest(BytesIO(buf.getvalue()))
        self.assertEqual(decoded, result.manifest)
        self.assertEqual(manifest_from_bytes(manifest_bytes(result.manifest)), result.manifest)

    def _data(self):
        return b"A" + bytes([0xFF]) + "α".encode() + bytes([0xE0])

    def test_truncation_and_corruption_are_rejected(self):
        result = ingest((self._data(),))
        wire = manifest_bytes(result.manifest)
        for bad in (wire[:-1], wire + b"x", wire[:9], wire[:8]):
            with self.subTest(case=len(bad)):
                with self.assertRaises(ManifestError):
                    manifest_from_bytes(bad)
        flipped = wire[:-1] + bytes([wire[-1] ^ 0x01])
        with self.assertRaises(ManifestError):
            manifest_from_bytes(flipped)
        with self.assertRaises(ManifestError):
            manifest_from_bytes(b"not-a-manifest")

    def test_entry_invariants(self):
        with self.assertRaises(ValueError):
            RecoveryEntry(ByteRange(0, 0), "x", 1, ByteRange(0, 4))
        with self.assertRaises(ValueError):
            RecoveryEntry(ByteRange(0, 1), "x", 2, ByteRange(0, 4))


class RecoveryFailureTests(unittest.TestCase):
    def setUp(self):
        self.raw = b"A" + bytes([0xFF, 0xC3]) + "β".encode()
        self.result = ingest((self.raw,))

    def test_truncated_target_raises(self):
        target = self.result.target
        for cut in range(len(target)):
            with self.subTest(cut=cut):
                with self.assertRaises(RecoveryError):
                    restore_bytes(target[:cut], self.result.manifest)

    def test_corrupted_target_byte_raises(self):
        target = bytearray(self.result.target)
        for index in (0, len(target) // 2, len(target) - 1):
            damaged = bytes(target[:index]) + bytes([target[index] ^ 0xFF]) + bytes(target[index + 1:])
            with self.subTest(index=index):
                with self.assertRaises(RecoveryError):
                    restore_bytes(damaged, self.result.manifest)

    def test_dangling_escape_at_end_is_an_error(self):
        with self.assertRaises(RecoveryError):
            restore_bytes(self.result.target + b"\x1b", self.result.manifest)

    def test_extra_target_bytes_are_rejected(self):
        with self.assertRaises(RecoveryError):
            restore_bytes(self.result.target + b"X", self.result.manifest)

    def test_manifest_target_length_mismatch(self):
        manifest = self.result.manifest
        shorter = IngestManifest_shrink(manifest)
        with self.assertRaises(RecoveryError):
            restore_bytes(self.result.target, shorter)

    def test_token_outside_any_entry_is_rejected(self):
        # A well-formed token byte shape appearing where the manifest expects
        # ordinary text must not be interpreted as a recovery token.
        raw = b"\x1bR41"
        result = ingest((raw,))
        self.assertEqual(result.manifest.entries, ())
        self.assertEqual(restore_bytes(result.target, result.manifest), raw)

    def test_stream_block_sizes_all_recover(self):
        for block_size in (1, 2, 3, 5, 64):
            with self.subTest(block_size=block_size):
                out = BytesIO()
                restore_stream(
                    BytesIO(self.result.target), out, self.result.manifest,
                    block_size=block_size,
                )
                self.assertEqual(out.getvalue(), self.raw)


def IngestManifest_shrink(manifest):
    from glyphferry.ingest import IngestManifest
    return IngestManifest(
        manifest.input_bytes,
        manifest.target_bytes - 1,
        manifest.input_sha256,
        manifest.target_sha256,
        manifest.entries,
    )


class ProvenanceTests(unittest.TestCase):
    def test_source_ranges_backing_recovery_information(self):
        # 0xC3 0xFF: the lead emits a one-byte invalid-continuation event for
        # its maximal valid prefix, then 0xFF is a separate invalid-lead event.
        raw = b"HEAD" + bytes([0xFF]) + b"MIDDLE" + bytes([0xC3, 0xFF]) + b"END"
        result = ingest((raw,))
        index = RecoveryIndex(result.manifest)
        source_ranges = index.recovered_source_ranges()
        self.assertEqual(
            source_ranges,
            (ByteRange(4, 5), ByteRange(11, 12), ByteRange(12, 13)),
        )

    def test_output_query_resolves_to_original_byte_intervals(self):
        raw = b"HEAD" + bytes([0xFF]) + b"MIDDLE" + bytes([0xC3, 0xFF]) + b"END"
        result = ingest((raw,))
        manifest = result.manifest
        first, second, third = manifest.entries
        self.assertEqual(
            (second.extent, third.extent),
            (ByteRange(11, 12), ByteRange(12, 13)),
        )
        # A query cutting through the middle of a token still maps the whole
        # contributing entry back to its full original interval.
        middle = ByteRange(first.output.start + 1, first.output.start + 2)
        self.assertEqual(manifest.source_ranges_for_output(middle), (first.extent,))
        span = ByteRange(second.output.start, third.output.end)
        self.assertEqual(
            manifest.source_ranges_for_output(span),
            (second.extent, third.extent),
        )
        # Plain-text output coordinates map to no recovery range.
        self.assertEqual(manifest.source_ranges_for_output(ByteRange(0, 1)), ())

    def test_entry_lookup_by_source_position(self):
        raw = b"AB" + bytes([0xFF, 0xFE]) + b"C"
        result = ingest((raw,))
        first, second = result.manifest.entries
        self.assertEqual(result.manifest.entry_at_source(2), first)
        self.assertEqual(result.manifest.entry_at_source(3), second)
        self.assertIsNone(result.manifest.entry_at_source(0))
        self.assertIsNone(result.manifest.entry_at_source(4))
        with self.assertRaises(IndexError):
            result.manifest.entry_at_source(len(raw))

    def test_output_lookup_rejects_out_of_range(self):
        result = ingest((b"X" + bytes([0xFF]),))
        with self.assertRaises(ValueError):
            result.manifest.source_ranges_for_output(
                ByteRange(0, result.manifest.target_bytes + 1)
            )

    def test_manifest_never_carries_the_whole_input(self):
        marker = b"PLAINTEXT-MARKER-WORDS-1234567890"
        raw = marker + bytes([0xFF]) + b"tail"
        result = ingest((raw,))
        wire = manifest_bytes(result.manifest)
        # Entries describe locations only; no source payload is stored at all.
        self.assertNotIn(marker, wire)
        tokenized = sum(len(entry.extent) for entry in result.manifest.entries)
        self.assertLess(tokenized, len(raw))
        self.assertEqual(tokenized, 1)
        # A clean input needs zero recovery bytes.
        clean = ingest((b"all readable ascii " + "αβ".encode(),))
        self.assertEqual(clean.manifest.entries, ())
        self.assertEqual(manifest_bytes(clean.manifest).count(b"\x1b"), 0)


class BaselineCompatibilityTests(unittest.TestCase):
    def test_clean_target_is_valid_baseline_shiftlog(self):
        from glyphferry.decoder import decode_chunks
        from glyphferry.input.profile import Encoding
        raw = "αβγ\nA\tω\r".encode("utf-8")
        result = ingest((raw,))
        self.assertEqual(result.manifest.entries, ())
        events = tuple(decode_chunks((result.target,), Encoding.SHIFTLOG))
        self.assertEqual("".join(e.text for e in events), "αβγ\nA\tω\r")
        self.assertFalse(any(e.reason for e in events))


class FuzzRoundtripTests(unittest.TestCase):
    def test_random_byte_streams_survive_every_cut(self):
        rng = random.Random(20261208)
        text_fragments = [
            "αβγ", "中文字", "😀🎉", "é", "﻿", "plain ASCII", "\t\n\r",
            "ω", "a̐", "\x1b",
        ]
        for iteration in range(60):
            pieces = []
            for _ in range(rng.randint(1, 8)):
                choice = rng.randrange(4)
                if choice == 0:
                    pieces.append(bytes(rng.randrange(256) for _ in range(rng.randint(1, 6))))
                elif choice == 1:
                    pieces.append(rng.choice(text_fragments).encode("utf-8"))
                elif choice == 2:
                    pieces.append(bytes([rng.choice((0xC0, 0xC3, 0xE0, 0xED, 0xF0, 0xF4, 0xFF))]))
                else:
                    pieces.append(b"\x1b" * rng.randint(1, 3) + b"R41")
            raw = b"".join(pieces)
            result = ingest((raw,))
            self.assertEqual(restore_bytes(result.target, result.manifest), raw)
            # Cut both the ingest input and the recovery stream at random points.
            cuts = sorted(rng.sample(range(len(raw) + 1), rng.randint(0, min(4, len(raw)))))
            chunked = ingest(cut_at(raw, cuts))
            self.assertEqual(chunked.target, result.target)
            out = BytesIO()
            restore_stream(
                BytesIO(result.target), out, result.manifest,
                block_size=rng.choice((1, 2, 3, 7, 64)),
            )
            self.assertEqual(out.getvalue(), raw)


class DeliveryAuditTests(unittest.TestCase):
    def test_verify_accepts_valid_delivery(self):
        raw = b"ok" + bytes([0xFF, 0xC3]) + "α".encode()
        result = ingest((raw,))
        verify_delivery(result.target, result.manifest)  # must not raise

    def test_verify_rejects_target_byte_tamper(self):
        result = ingest((b"x" + bytes([0xFF]),))
        damaged = bytearray(result.target)
        damaged[-1] ^= 0x01
        with self.assertRaises(RecoveryError):
            verify_delivery(bytes(damaged), result.manifest)

    def test_verify_rejects_manifest_with_phantom_entry(self):
        result = ingest((b"plain ascii",))
        self.assertEqual(result.manifest.entries, ())
        bogus_entry = RecoveryEntry(
            ByteRange(0, 1), "forged", 1, ByteRange(0, TOKEN_BYTES)
        )
        forged = IngestManifest_build(result.manifest, (bogus_entry,))
        with self.assertRaises(RecoveryError):
            verify_delivery(result.target, forged)

    def test_verify_rejects_length_and_digest_mismatch(self):
        # No entries means construction succeeds even with a wrong declared
        # length; verification must still catch the disagreement.
        result = ingest((b"plain ascii",))
        self.assertEqual(result.manifest.entries, ())
        shorter = IngestManifest_build(
            result.manifest, (),
            target_bytes=result.manifest.target_bytes - 1,
        )
        with self.assertRaises(RecoveryError):
            verify_delivery(result.target, shorter)

    def test_ordinary_token_lookalike_passes_audit_and_restores(self):
        raw = b"esc \x1bR41 and \x1bRFF text"
        result = ingest((raw,))
        verify_delivery(result.target, result.manifest)
        self.assertEqual(result.manifest.entries, ())
        self.assertEqual(restore_bytes(result.target, result.manifest), raw)


def IngestManifest_build(manifest, entries, *, target_bytes=None):
    from glyphferry.ingest import IngestManifest
    return IngestManifest(
        manifest.input_bytes,
        manifest.target_bytes if target_bytes is None else target_bytes,
        manifest.input_sha256,
        manifest.target_sha256,
        entries,
    )


class ExhaustiveRecoveryTests(unittest.TestCase):
    def test_every_byte_value_roundtrips_through_tokens(self):
        raw = bytes(range(256))
        result = ingest((raw,))
        self.assertEqual(restore_bytes(result.target, result.manifest), raw)
        # Every malformed/non-ASCII byte is represented by exactly one token.
        ascii_native = sum(1 for value in raw if value < 0x80)
        self.assertEqual(
            result.manifest.token_count(),
            len(raw) - ascii_native,
        )

    def test_all_two_byte_sequences_are_recoverable(self):
        # Every adjacent byte pair, including every malformed UTF-8 shape, in
        # one stream: proves no byte combination is lost or mis-tokenized.
        raw = bytes(value for pair in ((a, b) for a in range(256) for b in range(256))
                    for value in pair)
        result = ingest((raw[:1000], raw[1000:60000], raw[60000:]))
        self.assertEqual(restore_bytes(result.target, result.manifest), raw)
        out = BytesIO()
        restore_stream(BytesIO(result.target), out, result.manifest, block_size=7)
        self.assertEqual(out.getvalue(), raw)


class MalformedManifestFieldTests(unittest.TestCase):
    def test_bad_reason_and_extra_entry_fields_rejected(self):
        import json
        from glyphferry.ingest.manifest import MAGIC, _HEADER, _document
        from hashlib import sha256
        result = ingest((b"A" + bytes([0xFF]),))
        # Rebuild the JSON body directly to inject schema violations.
        payload = json.loads(_document(result.manifest))
        payload["entries"][0]["reason"] = "BAD REASON!"
        body = json.dumps(payload, separators=(",", ":")).encode("ascii")
        wire = MAGIC + _HEADER.pack(len(body), sha256(body).digest()) + body
        with self.assertRaises(ManifestError):
            manifest_from_bytes(wire)

    def test_boolean_and_float_lengths_rejected(self):
        import json
        from glyphferry.ingest.manifest import MAGIC, _HEADER, _document
        from hashlib import sha256
        result = ingest((b"clean",))
        payload = json.loads(_document(result.manifest))
        payload["input_bytes"] = 5.0
        body = json.dumps(payload, separators=(",", ":")).encode("ascii")
        wire = MAGIC + _HEADER.pack(len(body), sha256(body).digest()) + body
        with self.assertRaises(ManifestError):
            manifest_from_bytes(wire)


class HardeningTests(unittest.TestCase):
    def test_source_extent_must_match_token_count(self):
        # One token per source byte is an invariant; a forged wider source
        # extent must be rejected at construction, preventing provenance lies.
        with self.assertRaises(ValueError):
            RecoveryEntry(ByteRange(2, 5), "forged", 1, ByteRange(0, TOKEN_BYTES))
        with self.assertRaises(ValueError):
            RecoveryEntry(ByteRange(0, 10), "x", 2, ByteRange(0, 2 * TOKEN_BYTES))

    def test_forged_wide_extent_rejected_via_wire(self):
        import json
        from hashlib import sha256
        from glyphferry.ingest.manifest import MAGIC, _HEADER, _document
        result = ingest((b"AB" + bytes([0xFF]) + b"CD",))
        payload = json.loads(_document(result.manifest))
        payload["entries"][0]["source"] = [2, 5]  # claims 3 bytes, only 1 token
        body = json.dumps(payload, separators=(",", ":")).encode("ascii")
        wire = MAGIC + _HEADER.pack(len(body), sha256(body).digest()) + body
        with self.assertRaises(ManifestError):
            manifest_from_bytes(wire)

    def test_boolean_version_is_rejected(self):
        import json
        from hashlib import sha256
        from glyphferry.ingest.manifest import MAGIC, _HEADER, _document
        result = ingest((b"clean",))
        payload = json.loads(_document(result.manifest))
        payload["version"] = True  # True == 1 under loose equality
        body = json.dumps(payload, separators=(",", ":")).encode("ascii")
        wire = MAGIC + _HEADER.pack(len(body), sha256(body).digest()) + body
        with self.assertRaises(ManifestError):
            manifest_from_bytes(wire)

    def test_streaming_truncation_through_token_raises(self):
        result = ingest((b"abc" + bytes([0xFF]),))
        for cut in range(len(result.target)):
            with self.subTest(cut=cut):
                with self.assertRaises(RecoveryError):
                    restore_stream(
                        BytesIO(result.target[:cut]), BytesIO(), result.manifest
                    )

    def test_token_at_eof_recovers_under_single_byte_blocks(self):
        raw = b"tail" + bytes([0xAB])
        result = ingest((raw,))
        out = BytesIO()
        restore_stream(BytesIO(result.target), out, result.manifest, block_size=1)
        self.assertEqual(out.getvalue(), raw)

    def test_unknown_selector_rejected_immediately_mid_stream(self):
        result = ingest((b"prefix" + bytes([0xFF]),))
        # A complete ESC Z is corruption regardless of following bytes.
        damaged = result.target[:4] + b"\x1bZ" + result.target[4:]
        with self.assertRaises(RecoveryError):
            restore_bytes(damaged, result.manifest)


if __name__ == "__main__":
    unittest.main()
