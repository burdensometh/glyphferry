import unittest
from itertools import combinations

from glyphferry import (
    ByteRange, Encoding, MalformedPolicy, OutputProfile, SessionConfig,
    UnmappablePolicy, VolumeBudgetError, split_volumes, transcode, transcode_volumes,
)
from glyphferry.decoder import decode_chunks
from glyphferry.spans.model import OutputKind


def cut_at(data, positions):
    endpoints = (0, *positions, len(data))
    return tuple(data[start:end] for start, end in zip(endpoints, endpoints[1:]))


def decode_volume(data: bytes, encoding: Encoding) -> str:
    return "".join(
        event.text
        for event in decode_chunks((data,), encoding)
        if event.text
    )


class VolumeBudgetTests(unittest.TestCase):
    def test_utf8_keeps_multibyte_chars_intact_and_maximizes(self):
        raw = "aαb😀".encode()  # target widths 1, 2, 1, 4
        result = transcode((raw,), SessionConfig())
        volumes = transcode_volumes((raw,), SessionConfig(), budget=4)
        # No volume exceeds the hard budget and no multibyte atom is split.
        self.assertTrue(all(volume.size <= 4 for volume in volumes.volumes))
        self.assertTrue(volumes.is_complete)
        # First volume holds a(1) + alpha(2) + b(1) = 4, the maximal prefix.
        self.assertEqual(volumes.volumes[0].data, "aαb".encode())
        # The 4-byte emoji needs its own whole volume.
        self.assertEqual(volumes.volumes[1].data, "😀".encode())
        self.assertEqual(len(volumes.volumes), 2)
        # Concatenated payload equals the ordinary whole-stream conversion.
        self.assertEqual(b"".join(v.data for v in volumes.volumes), result.target)
        # Every volume event is a complete scalar; no event straddles a boundary.
        for volume in volumes.volumes:
            self.assertTrue(all(len(event.raw) >= 1 for event in volume.events))

    def test_greedy_extends_each_volume_to_last_fitting_atom(self):
        volumes = transcode_volumes((b"ABCDEFG",), SessionConfig(), budget=3)
        self.assertEqual([v.data for v in volumes.volumes], [b"ABC", b"DEF", b"G"])
        self.assertTrue(all(v.size <= 3 for v in volumes.volumes))

    def test_chunk_cuts_do_not_change_volumes(self):
        raw = "αβγδε".encode()
        config = SessionConfig()
        expected = transcode_volumes((raw,), config, budget=5)
        for first, second in combinations(range(len(raw) + 1), 2):
            with self.subTest(first=first, second=second):
                got = transcode_volumes(cut_at(raw, (first, second)), config, budget=5)
                self.assertEqual(
                    [v.data for v in got.volumes],
                    [v.data for v in expected.volumes],
                )
                self.assertEqual(got.overflow, expected.overflow)

    def test_shiftlog_volumes_are_independently_decodable(self):
        raw = bytes.fromhex("fffe") + "αβγ".encode("utf-16-le")
        config = SessionConfig(target=OutputProfile(Encoding.SHIFTLOG))
        volumes = transcode_volumes((raw,), config, budget=6)
        self.assertTrue(all(v.size <= 6 for v in volumes.volumes))
        decoded = [decode_volume(v.data, Encoding.SHIFTLOG) for v in volumes.volumes]
        # Each volume decodes on its own and together preserve whole-stream text.
        self.assertEqual("".join(decoded), "αβγ")
        # Every Greek volume opens and closes the plane.
        for volume in volumes.volumes:
            kinds = [event.kind for event in volume.events]
            self.assertIn(OutputKind.SHIFT, kinds)
            self.assertEqual(kinds[-1], OutputKind.TERMINATOR)
        # Whole-stream conversion remains the reference semantics.
        self.assertEqual(transcode((raw,), config).target, bytes.fromhex("1b474142431b41"))

    def test_shiftlog_without_closing_shift_ends_in_plane(self):
        config = SessionConfig(target=OutputProfile(Encoding.SHIFTLOG, close_shift=False))
        volumes = transcode_volumes(("αβ".encode(),), config, budget=3)
        for volume in volumes.volumes:
            self.assertTrue(volume.size <= 3)
            self.assertEqual(
                [event.kind for event in volume.events][-1], OutputKind.SCALAR
            )
            # A decoder accepts EOF while the Greek plane is selected.
            self.assertEqual(decode_volume(volume.data, Encoding.SHIFTLOG) in "αβ", True)
        self.assertEqual(
            "".join(decode_volume(v.data, Encoding.SHIFTLOG) for v in volumes.volumes),
            "αβ",
        )

    def test_preamble_is_repeated_per_volume(self):
        config = SessionConfig(target=OutputProfile(Encoding.UTF16LE, preamble=True))
        volumes = transcode_volumes(("ab".encode(),), config, budget=4)
        self.assertEqual(len(volumes.volumes), 2)
        for volume in volumes.volumes:
            self.assertEqual(volume.data[:2], bytes.fromhex("fffe"))
            self.assertEqual(volume.control(), (ByteRange(0, 2),))
            expected_char = "a" if volume.sequence == 0 else "b"
            self.assertEqual(volume.data[2:].decode("utf-16-le"), expected_char)
            # The BOM makes the volume self-identifying without external state.
            self.assertEqual(volume.data.decode("utf-16-le"), "﻿" + expected_char)

    def test_preamble_larger_than_budget_is_rejected(self):
        config = SessionConfig(target=OutputProfile(Encoding.UTF16LE, preamble=True))
        with self.assertRaisesRegex(ValueError, "preamble"):
            transcode_volumes((b"ab",), config, budget=1)

    def test_standalone_overflow_reports_source_interval_and_skips(self):
        # A Greek ShiftLog atom needs open-shift(2) + payload(1) + close(2) = 5.
        config = SessionConfig(target=OutputProfile(Encoding.SHIFTLOG))
        volumes = transcode_volumes(("αA".encode(),), config, budget=3)
        self.assertFalse(volumes.is_complete)
        overflow = volumes.overflow
        self.assertEqual(len(overflow), 1)
        entry = overflow[0]
        self.assertEqual(entry.sources, (ByteRange(0, 2),))
        self.assertEqual(entry.atom_size, 1)
        self.assertEqual(entry.requested, "α")
        # The fitting ASCII atom is still published and the Greek atom is not split.
        self.assertEqual([v.data for v in volumes.volumes], [b"A"])
        self.assertNotIn(b"\x1bG", b"".join(v.data for v in volumes.volumes))
        with self.assertRaises(VolumeBudgetError) as caught:
            volumes.require_complete()
        self.assertIs(caught.exception.entry, entry)
        self.assertEqual(caught.exception.budget, 3)

    def test_overflow_replacement_char_keeps_malformed_source_origin(self):
        config = SessionConfig(malformed=MalformedPolicy.REPLACE)
        volumes = transcode_volumes((b"A\xffB",), config, budget=2)
        self.assertEqual([o.sources for o in volumes.overflow], [(ByteRange(1, 2),)])
        self.assertEqual(b"".join(v.data for v in volumes.volumes), b"AB")

    def test_all_atoms_overflow_publishes_no_partial_volumes(self):
        # Each UTF-16 atom needs BOM(2) + char(2) = 4; budget 3 fits neither.
        config = SessionConfig(target=OutputProfile(Encoding.UTF16LE, preamble=True))
        volumes = transcode_volumes(("ab".encode(),), config, budget=3)
        self.assertEqual(volumes.volumes, ())
        self.assertEqual(len(volumes.overflow), 2)
        self.assertFalse(volumes.is_complete)
        self.assertEqual(volumes.published_bytes, 0)
        with self.assertRaises(VolumeBudgetError):
            volumes.require_complete()
        with self.assertRaises(IndexError):
            volumes.locate(0, ByteRange(0, 1))

    def test_all_greek_atoms_overflow_without_preamble(self):
        config = SessionConfig(target=OutputProfile(Encoding.SHIFTLOG))
        volumes = transcode_volumes(("α".encode(),), config, budget=2)
        self.assertEqual(volumes.volumes, ())
        self.assertEqual(volumes.overflow[0].sources, (ByteRange(0, 2),))

    def test_overflow_preserves_noncontiguous_many_to_many_origins(self):
        # A + U+0315 + U+0300: canonical reordering gives a gapped origin pair,
        # matching the fixture in test_conversion.test_discontinuous_origin.
        raw = ("A\u0315\u0300").encode()  # A, U+0315, U+0300
        result = transcode((raw,), SessionConfig())
        self.assertEqual(
            result.output_events[0].origins, (ByteRange(0, 1), ByteRange(3, 5))
        )
        volumes = transcode_volumes((raw,), SessionConfig(), budget=1)
        global_by_extent = {event.extent: event for event in result.output_events}
        self.assertTrue(volumes.overflow)
        for entry in volumes.overflow:
            # The reported source interval is the global atom's origin verbatim.
            self.assertEqual(entry.sources, global_by_extent[entry.target].origins)
        leading = next(entry for entry in volumes.overflow if len(entry.sources) > 1)
        self.assertEqual(leading.sources, (ByteRange(0, 1), ByteRange(3, 5)))

    def test_every_published_byte_maps_to_global_source(self):
        raw = "Aé̀".encode()  # normalization produces many-to-many origins
        config = SessionConfig()
        volumes = transcode_volumes((raw,), config, budget=3)
        source_extent = volumes.source_extent
        for volume in volumes.volumes:
            for position in range(volume.size):
                local = ByteRange(position, position + 1)
                origins = volumes.locate(volume.sequence, local)
                self.assertTrue(origins)
                for span in origins:
                    self.assertTrue(source_extent.contains(span))
        # Global trace remains available and matches the ordinary run.
        self.assertEqual(
            volumes.global_trace().output.extent,
            transcode((raw,), config).trace().output.extent,
        )

    def test_control_bytes_are_distinguished_from_payload(self):
        config = SessionConfig(target=OutputProfile(Encoding.SHIFTLOG))
        volumes = transcode_volumes(("α".encode(),), config, budget=8)
        volume = volumes.volumes[0]
        # Layout: open shift [0,2), payload [2,3), terminator [3,5).
        self.assertEqual(volume.control(), (ByteRange(0, 2), ByteRange(3, 5)))
        payload = volume.origins(ByteRange(2, 3))
        self.assertEqual(payload, (ByteRange(0, 2),))
        # Control intervals carry no source attribution.
        control_events = [
            event for event in volume.events if event.kind not in (
                OutputKind.SCALAR, OutputKind.FALLBACK,
            )
        ]
        self.assertTrue(all(not event.origins for event in control_events))

    def test_local_target_coordinates_restart_at_zero(self):
        volumes = transcode_volumes((b"ABCDEF",), SessionConfig(), budget=2)
        for volume in volumes.volumes:
            self.assertEqual(volume.events[0].extent.start, 0)
            self.assertEqual(volume.target_span, ByteRange(0, volume.size))

    def test_split_result_requires_matching_config(self):
        result = transcode((b"AB",), SessionConfig())
        with self.assertRaises(TypeError):
            split_volumes(result, object(), 4)
        with self.assertRaises(TypeError):
            split_volumes(object(), SessionConfig(), 4)
        volumes = split_volumes(result, SessionConfig(), 4)
        self.assertEqual([v.data for v in volumes.volumes], [b"AB"])

    def test_invalid_budget_rejected(self):
        for bad in (0, -1, 1.5):
            with self.assertRaises((ValueError, TypeError)):
                transcode_volumes((b"A",), SessionConfig(), bad)

    def test_empty_input_has_no_publishable_payload(self):
        with self.assertRaisesRegex(ValueError, "payload"):
            transcode_volumes((b"",), SessionConfig(), budget=4)

    def test_fallback_event_packs_like_payload(self):
        config = SessionConfig(
            target=OutputProfile(Encoding.SHIFTLOG, unmappable=UnmappablePolicy.REPLACE),
        )
        volumes = transcode_volumes(("😀".encode(),), config, budget=4)
        self.assertTrue(volumes.is_complete)
        self.assertEqual(volumes.volumes[0].data, b"?")
        kinds = [event.kind for event in volumes.volumes[0].events]
        self.assertIn(OutputKind.FALLBACK, kinds)

    def test_volume_digests_and_sequences(self):
        from hashlib import sha256
        volumes = transcode_volumes((b"ABCDE",), SessionConfig(), budget=2)
        for index, volume in enumerate(volumes.volumes):
            self.assertEqual(volume.sequence, index)
            self.assertEqual(volume.sha256, sha256(volume.data).hexdigest())
        self.assertEqual(
            volumes.published_bytes, sum(v.size for v in volumes.volumes)
        )

    def test_every_volume_passes_target_layout_and_standalone_decode(self):
        from glyphferry.encoder.inspection import TargetLayout

        cases = (
            (SessionConfig(target=OutputProfile(Encoding.SHIFTLOG)), "αβγδεζη".encode(), 6),
            (SessionConfig(target=OutputProfile(Encoding.SHIFTLOG, close_shift=False)),
             "αβA".encode(), 4),
            (SessionConfig(target=OutputProfile(Encoding.UTF16BE, preamble=True)),
             "αβγ".encode(), 6),
            (SessionConfig(), "aαb😀".encode(), 5),
        )
        for config, raw, budget in cases:
            with self.subTest(config=config.target, budget=budget):
                volumes = transcode_volumes((raw,), config, budget)
                for volume in volumes.volumes:
                    # The canonical target state machine accepts the volume bytes.
                    TargetLayout(config.target, volume.events)
                    # The volume physically decodes on its own with no errors.
                    malformed = [
                        event
                        for event in decode_chunks((volume.data,), config.target.encoding)
                        if event.kind.value == "malformed"
                    ]
                    self.assertEqual(malformed, [])

    def test_cross_volume_text_matches_whole_stream_semantics(self):
        config = SessionConfig(target=OutputProfile(Encoding.SHIFTLOG))
        raw = "αAβ\nB".encode()
        volumes = transcode_volumes((raw,), config, budget=5)
        joined = "".join(
            decode_volume(volume.data, Encoding.SHIFTLOG) for volume in volumes.volumes
        )
        # Decoding the independently published volumes yields the normalized text.
        self.assertEqual(joined, "αAβ\nB")
        # Which is exactly the rendered payload of the whole-stream conversion.
        whole = transcode((raw,), config)
        rendered = "".join(
            event.rendered
            for event in whole.output_events
            if event.kind in (OutputKind.SCALAR, OutputKind.FALLBACK)
        )
        self.assertEqual(joined, rendered)

    def test_volume_local_origin_matches_global_trace_atom(self):
        raw = "αβ".encode()
        config = SessionConfig()
        volumes = transcode_volumes((raw,), config, budget=2)
        global_index = volumes.global_trace()
        global_payload = [
            event for event in global_index.output.events
            if event.kind in (OutputKind.SCALAR, OutputKind.FALLBACK)
        ]
        local_payload = [
            (volume, event)
            for volume in volumes.volumes
            for event in volume.events
            if event.kind in (OutputKind.SCALAR, OutputKind.FALLBACK)
        ]
        # Same payload atoms, in order; the local volume origin is the global one.
        self.assertEqual(len(local_payload), len(global_payload))
        for (volume, local_event), global_event in zip(local_payload, global_payload):
            self.assertEqual(local_event.rendered, global_event.rendered)
            self.assertEqual(
                volume.origins(local_event.extent), global_event.origins
            )


if __name__ == "__main__":
    unittest.main()
