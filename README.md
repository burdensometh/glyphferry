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

## Reversible ShiftLog ingestion

`glyphferry.ingest` turns arbitrary UTF-8 bytes into readable ShiftLog while keeping the delivery reversible. Normalization is disabled and the initial U+FEFF is an ordinary character, so representable scalars pass through untouched. Bad UTF-8 runs and scalars ShiftLog cannot encode become four-byte recovery tokens (`ESC R` followed by two uppercase hex digits, one token per source byte); a separate manifest records their original byte intervals. The manifest stores locations only, never a copy of the input.

```python
from glyphferry.ingest import ingest, restore_bytes, restore_stream, write_manifest

result = ingest(chunks)                 # chunks may split any marker or sequence
original = restore_bytes(result.target, result.manifest)
assert original == b"".join(chunks)

# Streaming recovery tolerates arbitrary block sizes, including 1-byte blocks.
with open("sidecar.gfr", "wb") as sidecar:
    write_manifest(sidecar, result.manifest)
digest = restore_stream(target_handle, output_handle, result.manifest)
```

- Ordinary text that happens to look like an escape or a recovery token stays faithful: tokens are honored only at offsets the manifest records.
- Truncated or corrupted deliveries raise `RecoveryError`/`ManifestError`; target and restored-input SHA-256 digests are verified on every recovery.
- `manifest.recovered_ranges()` and `manifest.source_ranges_for_output(span)` answer which original byte intervals back any piece of recovery information, in both coordinate systems.
- `verify_delivery(target, manifest)` audits the token/manifest correspondence without reconstructing the input.

## Run from a source checkout

CPython 3.11 or 3.12 and the standard library are sufficient. Run from the repository root with bytecode output disabled if the checkout is frozen.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
PYTHONDONTWRITEBYTECODE=1 python3 -m examples.native_demo
```
