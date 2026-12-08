# GlyphFerry

GlyphFerry is a Python library for reading log bytes and publishing transcoded bytes with an exact relationship to their input. UTF-8, both UTF-16 byte orders, and the locally defined ShiftLog encoding are supported.

```python
from glyphferry import ByteRange, Encoding, OutputProfile, SessionConfig, transcode

result = transcode(
    [bytes.fromhex("ff"), bytes.fromhex("fe 41 00 01"), bytes.fromhex("03")],
    SessionConfig(target=OutputProfile(Encoding.UTF8)),
)
assert result.target == "Á".encode()
assert result.trace().from_output(ByteRange(0, 2)).origins == (ByteRange(2, 6),)
```

## Segmented log streams

A continuous log stream may instead carry back-to-back binary segments. Each segment is `code:u8 | length:u16BE | payload`, where code `1`=UTF-8, `2`=UTF-16LE, `3`=UTF-16BE and `4`=ShiftLog. `transcode_segments` is chunk-incremental: any cut of the same bytes (including cuts inside a header, length field, payload or one-byte delivery) returns an equal `SegmentResult`.

```python
from glyphferry import SegmentFramingError, SessionConfig, transcode_segments
from glyphferry.input import pack_segment

wire = pack_segment(1, "Aé".encode()) + pack_segment(4, bytes.fromhex("1b4741"))
result = transcode_segments([wire[i:i + 7] for i in range(0, len(wire), 7)])
assert result.target == "Aéα".encode()
assert result.trace().from_output(ByteRange(3, 5)).origins == (ByteRange(11, 12),)
assert result.segments[1].payload == ByteRange(9, 12)
```

Segment headers are source evidence with original stream coordinates but never enter the character stream; each payload is decoded with its own code. Every segment independently finalizes truncated characters, resets the ShiftLog plane and closes its normalization/newline units at the boundary, while all outputs still form one continuous target stream with continuous output coordinates. Source events, diagnostics and both trace directions use offsets in the original framed bytes (headers included). An unknown code or a truncated frame raises `SegmentFramingError` by default; with `continue_on_error=True` the bad segment is recorded in `result.segments` as `rejected` (with its coordinate reason and diagnostic) and contributes no target bytes while later segments are converted. `SegmentSession` offers the stateful `feed`/`finish` API and `transcode_segment_stream` adapts blocking binary handles with `StreamFailure` receipts.

## Conversion contracts

- Byte coordinates are zero-based and half-open. `Session.feed` accepts arbitrary chunk sizes, including empty chunks and cuts within markers, code points, surrogate pairs, and ShiftLog selectors.
- Automatic input selection examines the initial BOM and then uses the configured fallback. An explicitly selected UTF encoding recognizes only its own initial marker. Keep, strip, require and forbid control handling of the recognized marker. Source events retain the original bytes and absolute positions.
- A source error can stop, become a replacement character, or be skipped. Skipping creates a normalization and newline boundary. Target fallback is separately configured. An explicitly requested output BOM and target shift sequences have output coordinates with no source attribution.
- UTF-8 corruption consumes the longest valid prefix of a possible scalar before the inconsistent byte. UTF-16 reports unpaired surrogates and odd trailing bytes separately.
- ShiftLog starts in the ASCII plane. `1b 41` selects ASCII and `1b 47` selects Greek. Greek uses bytes 41–58 for α–ω in alphabet order without final sigma. Escape doubles to quote itself. LF, CR and TAB have their ordinary meaning in either plane. Unknown escape selectors leave the selector byte for ordinary decoding. The decoder accepts EOF in either plane. By default the encoder restores ASCII on close.
- Unicode normalization uses the runtime Unicode table. An optional unit cap limits unclosed normalization state. Origin lists preserve noncontiguous contributions and many-to-many relationships. Byte range queries include full contributing atoms even when the query cuts through a character.
- `transcode_stream` takes caller-owned blocking binary handles. A stream error carries separate committed and accepted target coordinates. `publish_target` stages a file before making it visible and supports a verified output digest. File publication requires the temporary file and destination to be on the same filesystem.
- `ReplayableSession` can create a portable pause containing original input chunks. Recovery replays that prefix into a verifier before sending new output. It requires the frozen Unicode table and matches the already committed target prefix. A target file with bytes past the recorded prefix is rejected.
- `write_archive` packages captured input, output and provenance. `read_archive` checks sections and partition structure, and `audit_archive` additionally compares text against whole-segment Unicode normalization and replays the trace. `verify_target_stream` compares a separate physical target.
- Record layouts separately declare each physical input record and optional source encoding and digest. `transcode_records` treats each entry as an independent log stream. Record packages retain failed record slots and offer per-record archive reads and global provenance queries.
- `transcode_segments` consumes the self-delimiting segment wire (`1`=UTF-8, `2`=UTF-16LE, `3`=UTF-16BE, `4`=ShiftLog; 2-byte big-endian length). Chunk cuts never change the result; headers stay out of the character stream; each segment fences incomplete characters, ShiftLog planes and normalization while sharing one continuous target. Unknown codes and truncated frames are rejected segment publications with original-stream coordinates in diagnostics and both trace directions; `continue_on_error` retains them as rejected outcomes.

## Run from a source checkout

CPython 3.11 or 3.12 and the standard library are sufficient. Run from the repository root with bytecode output disabled if the checkout is frozen.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
PYTHONDONTWRITEBYTECODE=1 python3 -m examples.native_demo
```
