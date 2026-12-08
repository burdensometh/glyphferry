"""Input probing, byte sources and declared encoding profiles."""

from glyphferry.input.chunks import InputChunk, partition, read_chunks
from glyphferry.input.profile import Encoding, InputProfile, MarkerPolicy
from glyphferry.input.segments import (
    SEGMENT_ENCODINGS,
    SEGMENT_HEADER_SIZE,
    SegmentCode,
    SegmentFramer,
    SegmentFrame,
    TruncatedSegment,
    pack_segment,
)

__all__ = [
    "Encoding", "InputChunk", "InputProfile", "MarkerPolicy", "partition",
    "read_chunks", "SEGMENT_ENCODINGS", "SEGMENT_HEADER_SIZE", "SegmentCode",
    "SegmentFramer", "SegmentFrame", "TruncatedSegment", "pack_segment",
]
