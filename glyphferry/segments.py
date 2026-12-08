"""Public segmented-log-stream entry point.

The framing parser lives in :mod:`glyphferry.input.segments` and the
stateful transcoding orchestration in :mod:`glyphferry.session.segments`.
This module re-exports the complete public surface for ``from glyphferry.segments
import ...`` callers.
"""

from glyphferry.input.segments import (
    SEGMENT_ENCODINGS,
    SEGMENT_HEADER_SIZE,
    SegmentCode,
    SegmentFramer,
    SegmentFrame,
    TruncatedSegment,
    pack_segment,
)
from glyphferry.session.segments import (
    SegmentFramingError,
    SegmentFormatError,
    SegmentOutcome,
    SegmentProtocolError,
    SegmentPublication,
    SegmentResult,
    SegmentSession,
    transcode_segment,
    transcode_segment_stream,
    transcode_segmented,
    transcode_segments,
)

__all__ = [
    "SEGMENT_ENCODINGS",
    "SEGMENT_HEADER_SIZE",
    "SegmentCode",
    "SegmentFramer",
    "SegmentFrame",
    "TruncatedSegment",
    "pack_segment",
    "SegmentFramingError",
    "SegmentFormatError",
    "SegmentProtocolError",
    "SegmentOutcome",
    "SegmentPublication",
    "SegmentResult",
    "SegmentSession",
    "transcode_segment",
    "transcode_segment_stream",
    "transcode_segmented",
    "transcode_segments",
]
