"""Contract tests for the binary segmented log-stream entry point.

The wire format is ``code:u8 | length:u16BE | payload`` with codes
1=UTF-8, 2=UTF-16LE, 3=UTF-16BE, 4=ShiftLog. These tests pin down chunk
invariance, per-segment state fences, original-stream coordinates and the
publication rules for invalid or truncated segments.
"""

from itertools import combinations
from io import BytesIO
import unittest

from glyphferry import (
    ByteRange,
    Encoding,
    InputProfile,
    MalformedPolicy,
    MarkerPolicy,
    OutputProfile,
    SegmentFramingError,
    SegmentPublication,
    SessionConfig,
    transcode,
    transcode_segment_stream,
    transcode_segments,
)
from glyphferry.input import SegmentCode, SegmentFramer, pack_segment
from glyphferry.session.engine import RunState, SourceDecodingError
from glyphferry.session.segments import SegmentSession
from glyphferry.session.stream import StreamFailure, StreamOptions
from glyphferry.spans.evidence import summarize
from glyphferry.spans.model import OutputKind, SourceKind


def cut_at(data, positions):
    endpoints = (0, *positions, len(data))
    return tuple(data[start:end] for start, end in zip(endpoints, endpoints[1:]))


def chunk_plans(data):
    """Every delivery plan that must converge to the same result.

    Includes the whole buffer, all one-cut and two-cut partitions (with
    empty edge chunks), and one-byte-at-a-time delivery.
    """
    yield (data,)
    for cut in range(len(data) + 1):
        yield (data[:cut], data[cut:])
    for first, second in combinations(range(len(data) + 1), 2):
        yield cut_at(data, (first, second))
    yield tuple(bytes([value]) for value in data)


def frame_key(frame):
    return (
        frame.index, frame.code, frame.encoding, frame.offset,
        frame.length, frame.header, frame.payload,
    )


class SegmentWireTests(unittest.TestCase):
    def test_codes_select_encoding_and_headers_stay_out_of_text(self):
        raw = b""
        raw += pack_segment(SegmentCode.UTF8, "Aé".encode("utf-8"))
        raw += pack_segment(SegmentCode.UTF16LE, "AB".encode("utf-16-le"))
        raw += pack_segment(SegmentCode.UTF16BE, "AB".encode("utf-16-be"))
        raw += pack_segment(SegmentCode.SHIFTLOG, bytes.fromhex("1b4741"))

        result = transcode_segments((raw,), SessionConfig())
        self.assertEqual(result.target, "AéABABα".encode("utf-8"))
        self.assertEqual([o.code for o in result.segments], [1, 2, 3, 4])
        self.assertEqual(
            [o.encoding for o in result.segments],
            [Encoding.UTF8, Encoding.UTF16LE, Encoding.UTF16BE, Encoding.SHIFTLOG],
        )
        self.assertTrue(all(o.published for o in result.segments))

        expected_ranges = (
            (ByteRange(0, 3), ByteRange(3, 6), ByteRange(0, 6), ByteRange(0, 3)),
            (ByteRange(6, 9), ByteRange(9, 13), ByteRange(6, 13), ByteRange(3, 5)),
            (ByteRange(13, 16), ByteRange(16, 20), ByteRange(13, 20), ByteRange(5, 7)),
            (ByteRange(20, 23), ByteRange(23, 26), ByteRange(20, 26), ByteRange(7, 9)),
        )
        for outcome, (header, payload, frame, target) in zip(
            result.segments, expected_ranges
        ):
            self.assertEqual(outcome.header, header)
            self.assertEqual(outcome.payload, payload)
            self.assertEqual(outcome.frame, frame)
            self.assertEqual(outcome.target, target)

        index = result.trace()
        self.assertEqual(
            index.from_output(ByteRange(0, len(result.target))).origins,
            (ByteRange(3, 6), ByteRange(9, 13), ByteRange(16, 20), ByteRange(25, 26)),
        )
        projection = index.from_source(ByteRange(0, len(raw)))
        self.assertEqual(projection.outputs, (ByteRange(0, 9),))
        # Every three-byte header plus the ShiftLog selector is unlinked.
        self.assertEqual(
            projection.unmapped,
            (ByteRange(0, 3), ByteRange(6, 9), ByteRange(13, 16), ByteRange(20, 25)),
        )
        self.assertEqual(summarize(index).unmapped, projection.unmapped)

    def test_identical_payload_bytes_follow_segment_code(self):
        raw = pack_segment(Encoding.UTF16LE, b"\x41\x00")
        raw += pack_segment(Encoding.UTF16BE, b"\x41\x00")
        result = transcode_segments((raw,))
        # 0x0041 is 'A' in LE; 0x4100 is U+4100 ('䄀') in BE.
        self.assertEqual(result.target.hex(), "41e48480")
        index = result.trace()
        self.assertEqual(
            index.from_output(ByteRange(0, 1)).origins, (ByteRange(3, 5),)
        )
        self.assertEqual(
            index.from_output(ByteRange(1, 4)).origins, (ByteRange(8, 10),)
        )

    def test_arbitrary_chunking_produces_identical_result(self):
        rich = b""
        rich += pack_segment(1, b"A")
        rich += pack_segment(1, "́".encode("utf-8"))
        rich += pack_segment(2, "αβ\nB😀".encode("utf-16-le"))
        rich += pack_segment(3, "Ω".encode("utf-16-be"))
        rich += pack_segment(4, bytes.fromhex("1b4741"))
        rich += pack_segment(4, b"A")
        rich += pack_segment(1, b"Z")
        config = SessionConfig(target=OutputProfile(Encoding.UTF8))
        expected = transcode_segments((rich,), config)
        self.assertEqual(
            expected.target.hex(),
            "41cc81ceb1ceb20a42f09f9880cea9ceb1415a",
        )

        for chunks in chunk_plans(rich):
            with self.subTest(chunk_lengths=tuple(len(c) for c in chunks)):
                self.assertEqual(transcode_segments(chunks, config), expected)

    def test_chunking_invariance_with_replacement_and_structural_fault(self):
        raw = pack_segment(1, b"A\xf0\x9f") + pack_segment(1, b"B")
        config = SessionConfig(malformed=MalformedPolicy.REPLACE)
        expected = transcode_segments((raw,), config)
        self.assertEqual(expected.target, b"A\xef\xbf\xbdB")
        for chunks in chunk_plans(raw):
            self.assertEqual(transcode_segments(chunks, config), expected)

        bad = bytes([5, 0, 1, 0x41]) + pack_segment(1, b"B")
        expected_bad = transcode_segments((bad,), continue_on_error=True)
        for chunks in chunk_plans(bad):
            self.assertEqual(
                transcode_segments(chunks, continue_on_error=True), expected_bad
            )

    def test_segment_local_incomplete_characters_do_not_cross_boundary(self):
        raw = pack_segment(1, b"A\xf0\x9f") + pack_segment(1, b"B")

        replaced = transcode_segments(
            (raw,), SessionConfig(malformed=MalformedPolicy.REPLACE)
        )
        self.assertEqual(replaced.target, b"A\xef\xbf\xbdB")
        diagnostic = replaced.diagnostics[0]
        self.assertEqual(diagnostic.reason, "utf8-truncated")
        # Original stream coordinates: header [0,3), A at 3, f0 9f at [4,6).
        self.assertEqual(diagnostic.origins, (ByteRange(4, 6),))
        self.assertEqual(diagnostic.raw, b"\xf0\x9f")
        # The following segment's bytes are decoded by its own fresh decoder.
        # Target layout: A=[0,1), replacement=[1,4), B=[4,5).
        self.assertEqual(
            replaced.trace().from_output(ByteRange(4, 5)).origins,
            (ByteRange(9, 10),),
        )

        skipped = transcode_segments(
            (raw,), SessionConfig(malformed=MalformedPolicy.SKIP)
        )
        self.assertEqual(skipped.target, b"AB")

        with self.assertRaises(SourceDecodingError) as caught:
            transcode_segments((raw,), SessionConfig(malformed=MalformedPolicy.STRICT))
        self.assertEqual(caught.exception.event.extent, ByteRange(4, 6))

        # An odd trailing UTF-16 byte is finalized inside its segment.
        odd = pack_segment(2, b"\x41")
        with self.assertRaises(SourceDecodingError) as caught:
            transcode_segments((odd,))
        self.assertEqual(caught.exception.event.reason, "utf16-odd-byte")
        self.assertEqual(caught.exception.event.extent, ByteRange(3, 4))
        odd_replaced = transcode_segments(
            (odd,), SessionConfig(malformed=MalformedPolicy.REPLACE)
        )
        self.assertEqual(odd_replaced.target, b"\xef\xbf\xbd")

    def test_shiftlog_plane_and_escapes_reset_per_segment(self):
        # First ShiftLog segment ends in the Greek plane; the next starts ASCII.
        raw = pack_segment(4, bytes.fromhex("1b4741")) + pack_segment(4, b"A")
        result = transcode_segments(
            (raw,), SessionConfig(target=OutputProfile(Encoding.UTF8))
        )
        self.assertEqual(result.target, "αA".encode("utf-8"))
        self.assertEqual(result.target.hex(), "ceb141")

        # A lone escape at the end of a segment is a segment-local truncation.
        truncated_escape = pack_segment(4, b"A\x1b")
        replaced = transcode_segments(
            (truncated_escape,),
            SessionConfig(malformed=MalformedPolicy.REPLACE),
        )
        self.assertEqual(replaced.target, b"A\xef\xbf\xbd")
        diagnostic = next(
            item for item in replaced.diagnostics
            if item.reason == "shiftlog-truncated-escape"
        )
        self.assertEqual(diagnostic.origins, (ByteRange(4, 5),))

        # Unknown selector consumes only the escape; the selector byte is then
        # decoded ordinarily in the segment's starting ASCII plane.
        unknown = pack_segment(4, bytes.fromhex("1b58"))
        unknown_result = transcode_segments(
            (unknown,), SessionConfig(malformed=MalformedPolicy.REPLACE)
        )
        self.assertEqual(unknown_result.target, b"\xef\xbf\xbdX")
        events = unknown_result.source_events
        self.assertEqual(events[1].extent, ByteRange(3, 4))
        self.assertEqual(events[1].reason, "shiftlog-unknown-escape")
        self.assertEqual(events[2].extent, ByteRange(4, 5))
        self.assertEqual(events[2].text, "X")

        # Doubled escape quotes itself as one literal ESC scalar.
        doubled = transcode_segments(
            (pack_segment(4, bytes.fromhex("1b1b")),),
            SessionConfig(target=OutputProfile(Encoding.UTF8)),
        )
        self.assertEqual(doubled.target, b"\x1b")

    def test_normalization_is_fenced_at_segment_boundaries(self):
        fenced = transcode_segments((
            pack_segment(1, b"A"),
            pack_segment(1, "́".encode("utf-8")),
        ))
        self.assertEqual(fenced.target, b"A\xcc\x81")
        joined = transcode_segments((pack_segment(1, b"A\xcc\x81"),))
        self.assertEqual(joined.target, b"\xc3\x81")
        # A combining mark cannot borrow a starter from the previous segment.
        index = fenced.trace()
        self.assertEqual(
            index.from_output(ByteRange(0, 3)).origins,
            (ByteRange(3, 4), ByteRange(7, 9)),
        )

    def test_one_continuous_target_stream(self):
        config = SessionConfig(target=OutputProfile(Encoding.SHIFTLOG))
        raw = pack_segment(1, "α".encode("utf-8")) + pack_segment(1, b"A")
        result = transcode_segments((raw,), config)
        # The shared target encoder behaves exactly like one ordinary stream
        # carrying the concatenated decoded text.
        self.assertEqual(
            result.target, transcode(("αA".encode("utf-8"),), config).target
        )
        self.assertEqual(result.target.hex(), "1b47411b4141")

        cursor = 0
        for event in result.output_events:
            self.assertEqual(event.extent.start, cursor)
            cursor = event.extent.end
        self.assertEqual(cursor, len(result.target))
        stitched = b"".join(
            result.target[outcome.target.start:outcome.target.end]
            for outcome in result.segments
        )
        self.assertEqual(stitched, result.target)

        preamble_config = SessionConfig(
            target=OutputProfile(Encoding.UTF16LE, preamble=True)
        )
        preambled = transcode_segments((
            pack_segment(1, b"A"), pack_segment(1, b"B"),
        ), preamble_config)
        self.assertEqual(preambled.target, b"\xff\xfeA\x00B\x00")
        self.assertEqual(
            sum(event.kind is OutputKind.PREAMBLE for event in preambled.output_events),
            1,
        )

    def test_invalid_code_is_rejected_not_published(self):
        bad = bytes([5, 0, 1, 0x41]) + pack_segment(1, b"B")

        with self.assertRaises(SegmentFramingError) as caught:
            transcode_segments((bad,))
        self.assertEqual(caught.exception.reason, "segment-invalid-code")
        self.assertEqual(caught.exception.extent, ByteRange(0, 1))
        self.assertEqual(caught.exception.code, 5)

        for chunks in chunk_plans(bad):
            with self.subTest(chunk_lengths=tuple(len(c) for c in chunks)):
                with self.assertRaises(SegmentFramingError) as error:
                    transcode_segments(chunks)
                self.assertEqual(error.exception.extent, ByteRange(0, 1))

        result = transcode_segments((bad,), continue_on_error=True)
        self.assertEqual(len(result.segments), 2)
        rejected, published = result.segments
        self.assertEqual(rejected.status, SegmentPublication.REJECTED)
        self.assertEqual(rejected.reason, "segment-invalid-code")
        self.assertEqual(rejected.frame, ByteRange(0, 4))
        self.assertIsNone(rejected.encoding)
        self.assertTrue(published.published)
        self.assertEqual(published.frame, ByteRange(4, 8))
        self.assertEqual(result.target, b"B")
        self.assertEqual(result.rejected_segments, (rejected,))
        self.assertEqual(result.published_segments, (published,))

        diagnostic = result.diagnostics[0]
        self.assertEqual(diagnostic.stage, "decode")
        self.assertEqual(diagnostic.origins, (ByteRange(0, 1),))
        self.assertEqual(diagnostic.raw, bytes([5, 0, 1]))

        index = result.trace()
        self.assertEqual(index.from_output(ByteRange(0, 1)).origins, (ByteRange(7, 8),))
        self.assertEqual(index.from_source(ByteRange(7, 8)).outputs, (ByteRange(0, 1),))
        code_query = index.from_source(ByteRange(0, 1))
        self.assertEqual(code_query.outputs, ())
        self.assertEqual(code_query.unmapped, (ByteRange(0, 1),))

    def test_truncated_segment_is_rejected(self):
        truncated_payload = pack_segment(1, b"ABC")[:-1]  # declares 3, has 2
        self.assertEqual(truncated_payload.hex(), "0100034142")
        with self.assertRaises(SegmentFramingError) as caught:
            transcode_segments((truncated_payload,))
        self.assertEqual(caught.exception.reason, "segment-truncated-payload")
        self.assertEqual(caught.exception.extent, ByteRange(0, 5))

        result = transcode_segments((truncated_payload,), continue_on_error=True)
        self.assertEqual(len(result.segments), 1)
        outcome = result.segments[0]
        self.assertFalse(outcome.complete)
        self.assertEqual(outcome.status, SegmentPublication.REJECTED)
        self.assertEqual(outcome.reason, "segment-truncated-payload")
        self.assertEqual(outcome.header, ByteRange(0, 3))
        self.assertEqual(outcome.payload, ByteRange(3, 5))
        self.assertEqual(result.target, b"")
        for a in range(len(truncated_payload) + 1):
            self.assertEqual(
                transcode_segments(
                    (truncated_payload[:a], truncated_payload[a:]),
                    continue_on_error=True,
                ),
                result,
            )

        partial_header = pack_segment(1, b"Z") + b"\x01\x00"
        second = transcode_segments((partial_header,), continue_on_error=True)
        self.assertEqual(
            [item.status for item in second.segments],
            [SegmentPublication.PUBLISHED, SegmentPublication.REJECTED],
        )
        self.assertEqual(second.target, b"Z")
        tail = second.rejected_segments[0]
        self.assertEqual(tail.reason, "segment-truncated-header")
        self.assertEqual(tail.frame, ByteRange(4, 6))
        self.assertEqual(tail.header, ByteRange(4, 6))
        self.assertEqual(tail.payload, ByteRange(6, 6))

    def test_framer_is_chunk_independent_and_honors_length(self):
        raw = (
            pack_segment(SegmentCode.UTF8, b"ABC")
            + pack_segment(SegmentCode.UTF16LE, "β".encode("utf-16-le"))
            + bytes([7, 0, 0])  # complete frame with unknown code 7, length 0
        )
        whole = list(SegmentFramer().feed(raw))
        self.assertEqual([frame.index for frame in whole], [0, 1, 2])
        self.assertIsNone(whole[2].encoding)
        self.assertEqual(whole[2].code, 7)

        framer = SegmentFramer()
        byte_by_byte = []
        for value in raw:
            byte_by_byte.extend(framer.feed(bytes([value])))
        self.assertEqual(
            [frame_key(frame) for frame in byte_by_byte],
            [frame_key(frame) for frame in whole],
        )
        self.assertIsNone(framer.finish())

        # A header followed by a declared length larger than the arrival is held.
        framer = SegmentFramer()
        frames = list(framer.feed(bytes([1, 0, 10])))
        self.assertEqual(frames, [])
        list(framer.feed(b"short"))
        truncated = framer.finish()
        self.assertIsNotNone(truncated)
        self.assertEqual(truncated.reason, "segment-truncated-payload")
        self.assertEqual(truncated.declared_length, 10)
        self.assertEqual(truncated.payload_extent, ByteRange(3, 8))

    def test_stream_adapter_and_failure_receipt(self):
        raw = pack_segment(1, "α".encode("utf-8"))
        raw += pack_segment(4, bytes.fromhex("1b4741"))
        config = SessionConfig(target=OutputProfile(Encoding.UTF8))

        target = BytesIO()
        result = transcode_segment_stream(
            BytesIO(raw), target, config,
            StreamOptions(block_size=1, keep_bytes=True, keep_events=True),
        )
        self.assertEqual(target.getvalue(), "αα".encode("utf-8"))
        self.assertEqual(result.target, target.getvalue())
        self.assertEqual(result.target, transcode_segments((raw,), config).target)

        with self.assertRaises(StreamFailure) as caught:
            transcode_segment_stream(
                BytesIO(bytes([9, 0, 0])), BytesIO(), options=StreamOptions(block_size=1)
            )
        self.assertIsInstance(caught.exception.cause, SegmentFramingError)
        self.assertEqual(caught.exception.progress.state, RunState.FAILED)

    def test_session_feed_api_is_terminal_after_strict_fault(self):
        session = SegmentSession(SessionConfig(target=OutputProfile(Encoding.UTF8)))
        raw = pack_segment(1, "α".encode("utf-8")) + pack_segment(1, b"B")
        for value in raw:
            session.feed(bytes([value]))
        result = session.finish()
        self.assertEqual(result.target, "αB".encode("utf-8"))
        self.assertEqual(session.state, RunState.FINISHED)

        failed = SegmentSession()
        with self.assertRaises(SourceDecodingError):
            failed.feed(pack_segment(1, bytes.fromhex("f09f")))
        self.assertEqual(failed.state, RunState.FAILED)
        with self.assertRaisesRegex(ValueError, "failed"):
            failed.finish()

    def test_marker_policy_applies_per_segment(self):
        payload = bytes.fromhex("fffe") + "A".encode("utf-16-le")
        raw = pack_segment(Encoding.UTF16LE, payload)

        stripped = transcode_segments((raw,), SessionConfig())
        self.assertEqual(stripped.target, b"A")
        self.assertTrue(
            any(
                event.kind is SourceKind.MARKER and event.extent == ByteRange(3, 5)
                for event in stripped.source_events
            )
        )

        kept_config = SessionConfig(source=InputProfile(marker=MarkerPolicy.KEEP))
        kept = transcode_segments((raw,), kept_config)
        self.assertEqual(kept.target, b"\xef\xbb\xbfA")


if __name__ == "__main__":
    unittest.main()
