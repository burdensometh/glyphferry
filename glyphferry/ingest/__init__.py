"""UTF-8 log ingestion into readable ShiftLog with byte-exact recovery.

The published ShiftLog text represents every representable scalar directly.
Input bytes that cannot survive the round trip (bad UTF-8, or scalars that
ShiftLog cannot encode) are emitted as recovery tokens whose meaning lives in
a separate recovery manifest. The manifest stores only the exceptional byte
runs, never a copy of the whole input.
"""

from glyphferry.ingest.ingestor import IngestResult, Ingestor, ingest
from glyphferry.ingest.manifest import (
    IngestManifest, ManifestError, RecoveryEntry, manifest_bytes, manifest_from_bytes,
    read_manifest, write_manifest,
)
from glyphferry.ingest.recovery import (
    RecoveryError, RecoveryIndex, restore_bytes, restore_stream, verify_delivery,
)
from glyphferry.ingest.tokens import (
    TOKEN_BYTES, TOKEN_SELECTOR, encode_token, is_token, token_hex_value,
)

__all__ = [
    "IngestManifest",
    "IngestResult",
    "Ingestor",
    "ManifestError",
    "RecoveryEntry",
    "RecoveryError",
    "RecoveryIndex",
    "TOKEN_BYTES",
    "TOKEN_SELECTOR",
    "encode_token",
    "ingest",
    "is_token",
    "manifest_bytes",
    "manifest_from_bytes",
    "read_manifest",
    "restore_bytes",
    "restore_stream",
    "token_hex_value",
    "verify_delivery",
    "write_manifest",
]
