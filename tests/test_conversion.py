from io import BytesIO
from itertools import combinations
import unittest
from unicodedata import normalize

from glyphferry import (
    ByteRange, Encoding, InputProfile, MalformedPolicy, MarkerPolicy, NewlineMode,
    NormalForm, NormalizationProfile, OutputProfile, Session, SessionConfig,
    UnmappablePolicy, transcode, transcode_stream,
)
from glyphferry.decoder import decode_chunks
from glyphferry.encoder.inspection import TargetLayout
from glyphferry.encoder.sink import TargetSink
from glyphferry.normalization.canonical import NormalizationLimit
from glyphferry.session.engine import RunState, SourceDecodingError
from glyphferry.session.stream import StreamFailure, StreamOptions
from glyphferry.spans.components import ComponentWalker, Direction
from glyphferry.spans.evidence import summarize
from glyphferry.spans.lines import LineIndex


def cut_at(data, positions):
    endpoints = (0, *positions, len(data))
    return tuple(data[start:end] for start, end in zip(endpoints, endpoints[1:]))


class ChoppyWriter(BytesIO):
    def write(self, data):
        return super().write(data[:1])


class FailAfter(BytesIO):
    def __init__(self, limit):
        super().__init__()
        self.limit = limit

    def write(self, data):
        remaining = self.limit - self.tell()
        if not remaining:
            raise OSError("controlled write failure")
        return super().write(data[:remaining])


class ConversionTests(unittest.TestCase):
    def test_utf16_marker_surrogate_and_shift_output(self):
        raw = bytes.fromhex("fffe") + "αβ\nB😀".encode("utf-16-le")
        profile = SessionConfig(
            target=OutputProfile(Encoding.SHIFTLOG, unmappable=UnmappablePolicy.REPLACE),
        )
        expected = transcode((raw,), profile)
        self.assertEqual(expected.target, b"\x1bGAB\n\x1bAB?")
        self.assertEqual(expected.decision.consumed, 2)
        self.assertEqual(expected.diagnostics[0].origins, (ByteRange(10, 14),))
        for first, second in combinations(range(len(raw) + 1), 2):
            with self.subTest(first=first, second=second):
                self.assertEqual(transcode(cut_at(raw, (first, second)), profile), expected)
        index = expected.trace()
        self.assertEqual(index.from_source(ByteRange(0, 2)).unmapped, (ByteRange(0, 2),))
        self.assertEqual(index.from_output(ByteRange(8, 9)).origins, (ByteRange(10, 14),))

    def test_probe_policy_keep_and_require(self):
        raw = bytes.fromhex("efbbbf") + b"X"
        keep = SessionConfig(source=InputProfile(marker=MarkerPolicy.KEEP))
        result = transcode((raw[:1], raw[1:2], raw[2:]), keep)
        self.assertEqual(result.target, raw)
        require = SessionConfig(source=InputProfile(marker=MarkerPolicy.REQUIRE))
        with self.assertRaisesRegex(ValueError, "missing-marker"):
            transcode((b"", bytes.fromhex("efbb")), require)

    def test_drop_fences_crlf_and_normalization(self):
        config = SessionConfig(malformed=MalformedPolicy.SKIP, newline=NewlineMode.LF)
        raw = b"A\xff" + "\u0301".encode() + b"\r\xff\n"
        result = transcode(tuple(bytes([byte]) for byte in raw), config)
        self.assertEqual(result.target, "A\u0301\n\n".encode())
        self.assertEqual(result.counters.newlines.lone_cr, 1)
        self.assertEqual(result.counters.newlines.lone_lf, 1)
        self.assertEqual(summarize(result.trace()).unmapped, (ByteRange(1, 2), ByteRange(5, 6)))

    def test_normal_forms_against_whole_string_oracle(self):
        corpus = (
            "\u0327\u0301\u0323", "e\u0315\u0301", "\u1100\u1161\u11a8",
            "\u0b47\u0b3e", "\ufb03\u0301", "\u2026", "Ω\u0313\u0345",
        )
        for form in (NormalForm.NFC, NormalForm.NFD, NormalForm.NFKC, NormalForm.NFKD):
            config = SessionConfig(normalization=NormalizationProfile(form))
            for left in corpus:
                for right in corpus:
                    text = left + right
                    raw = text.encode()
                    self.assertEqual(
                        transcode((bytes([value]) for value in raw), config).target.decode(),
                        normalize(form.value, text),
                    )

    def test_discontinuous_origin(self):
        raw = "A\u0315\u0300".encode()
        result = transcode((raw[:2], raw[2:]))
        self.assertEqual(result.target, "À\u0315".encode())
        self.assertEqual(result.output_events[0].origins, (ByteRange(0, 1), ByteRange(3, 5)))
        index = result.trace()
        component = ComponentWalker(index).connected_to(Direction.TARGET, ByteRange(0, 1))
        self.assertTrue(component.has_source_holes)
        self.assertEqual(component.target_extents, (ByteRange(0, 2),))

    def test_shiftlog_literal_escape_and_unassigned_bytes(self):
        raw = bytes.fromhex("1b47411b1b1b58421b41")
        events = tuple(decode_chunks((bytes([byte]) for byte in raw), Encoding.SHIFTLOG))
        self.assertEqual("".join(item.text for item in events), "α\x1bωβ")
        self.assertEqual([item.reason for item in events if item.reason], ["shiftlog-unknown-escape"])
        self.assertEqual(b"".join(item.raw for item in events), raw)

    def test_target_state_at_atom_boundary(self):
        config = SessionConfig(target=OutputProfile(Encoding.SHIFTLOG))
        run = transcode(("αβ".encode(),), config)
        layout = TargetLayout(config.target, run.output_events)
        self.assertFalse(layout.boundary_at(1).at_event_boundary)
        self.assertEqual(layout.boundary_at(3).plane.value, "greek")
        self.assertEqual(layout.boundary_at(6).plane.value, "ascii")
        with self.assertRaisesRegex(ValueError, "cuts"):
            layout.complete_atoms(ByteRange(1, 4))

    def test_output_line_columns_are_byte_aware(self):
        config = SessionConfig(target=OutputProfile(Encoding.UTF16LE, preamble=True))
        result = transcode(("α\r\n😀".encode(),), config)
        index = LineIndex(result.output_events)
        self.assertEqual(index.locate(0).column, None)
        self.assertTrue(index.locate(7).is_ending)
        self.assertEqual(index.locate(10).column, 1)
        self.assertEqual(index.from_columns(result.trace(), 2, 1, 1).origins, (ByteRange(4, 8),))

    def test_normalization_limit_and_strict_decode_are_terminal(self):
        run = Session(SessionConfig(normalization=NormalizationProfile(unit_limit=2)))
        with self.assertRaises(NormalizationLimit):
            run.feed("A\u0315\u0300".encode())
        self.assertEqual(run.state, RunState.FAILED)
        with self.assertRaisesRegex(ValueError, "failed"):
            run.finish()
        run = Session()
        run.feed(bytes.fromhex("f09f"))
        with self.assertRaises(SourceDecodingError) as raised:
            run.finish()
        self.assertEqual(raised.exception.event.extent, ByteRange(0, 2))

    def test_stream_short_write_and_failure_receipt(self):
        source = "α".encode()
        config = SessionConfig(target=OutputProfile(Encoding.SHIFTLOG))
        target = ChoppyWriter()
        result = transcode_stream(BytesIO(source), target, config, StreamOptions(block_size=1))
        self.assertEqual(target.getvalue(), bytes.fromhex("1b47411b41"))
        self.assertIsNone(result.target)
        run = Session(config, sink=TargetSink(FailAfter(1)))
        run.feed(source)
        with self.assertRaises(OSError):
            run.finish()
        self.assertEqual((run.progress.output_committed, run.progress.target_accepted), (0, 1))
        with self.assertRaises(StreamFailure) as caught:
            transcode_stream(BytesIO(b"A"), BytesIO(), options=StreamOptions(exact_input_bytes=2))
        self.assertIsInstance(caught.exception.cause, EOFError)
