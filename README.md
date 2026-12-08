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
- `build_correction` records one half-open source byte interval in a UTF-8 archive together with legal UTF-8 replacement bytes, the superseded interval pre-image, and fingerprints of the exact baseline archive container and source. `write_correction`/`read_correction` persist this as a small digested delta sidecar (`GFDELTA` frame); the base archive is never modified and still reads at its original coordinates. The delta stores no unchanged source or target body. `apply_correction` (or `Archive.correct`) splices the replacement into the full source and re-runs the archive config, so length changes and normalization or ShiftLog plane state that spills outside the interval are recomputed exactly as a fresh transcoding of the corrected input. The returned `Archive` supports `audit_archive`, `verify_target_stream` and both trace directions in corrected global coordinates; `load_corrected`/`CorrectedLog` pair a base file/stream with a delta and expose `from_source`, `from_output`, `source_window` and `output_window`. A delta bound to a different baseline, or a truncated/tampered/trailing delta, raises `CorrectionError` (a `WireError`). `install_correction` publishes the derived corrected archive without touching the base or the delta.

## Source correction deltas

A correction fixes one source byte interval of an archived UTF-8 log without
rewriting the archive:

```python
from io import BytesIO
from glyphferry import ByteRange, SessionConfig, transcode
from glyphferry.session.archive import Archive
from glyphferry.session.correction import (
    build_correction, write_correction, read_correction, apply_correction,
)
from glyphferry.session.audit import audit_archive

config = SessionConfig()
archive = Archive(config, transcode((b"e\xcc\x81",), config))  # NFC -> é
delta = build_correction(archive, 0, 1, b"a")                 # e -> a, still combines with U+0301

sidecar = BytesIO()
write_correction(sidecar, delta)
delta = read_correction(BytesIO(sidecar.getvalue()))

corrected = apply_correction(archive, delta)                  # re-transcodes b"a\xcc\x81"
assert corrected.result.target == "á".encode()
assert audit_archive(corrected, cuts=[1] * 8).ok
assert corrected.index().from_output(ByteRange(0, 2)).origins == (ByteRange(0, 3),)
```

The same workflow works with paths (`save_archive`/`save_correction`,
`load_correction`, `load_corrected(base_path, delta_path)`) and with
`Archive.correction_delta`/`Archive.correct`. Deltas are rejected when their
baseline fingerprints do not match the installed archive or when the frame is
truncated, corrupted, or carries trailing bytes.

## Run from a source checkout

CPython 3.11 or 3.12 and the standard library are sufficient. Run from the repository root with bytecode output disabled if the checkout is frozen.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
PYTHONDONTWRITEBYTECODE=1 python3 -m examples.native_demo
```
