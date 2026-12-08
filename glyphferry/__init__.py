"""GlyphFerry byte-oriented log transcoding library."""

from glyphferry.encoder import OutputProfile, UnmappablePolicy
from glyphferry.input import Encoding, InputProfile, MarkerPolicy
from glyphferry.normalization import NewlineMode, NormalForm, NormalizationProfile
from glyphferry.session import (
    MalformedPolicy,
    SegmentFramingError,
    SegmentOutcome,
    SegmentPublication,
    SegmentResult,
    SegmentSession,
    Session,
    SessionConfig,
    transcode,
    transcode_segment_stream,
    transcode_segments,
    transcode_stream,
)
from glyphferry.spans import ByteRange

__all__ = [
    "ByteRange", "Encoding", "InputProfile", "MalformedPolicy", "MarkerPolicy",
    "NewlineMode", "NormalForm", "NormalizationProfile", "OutputProfile", "Session",
    "SessionConfig", "UnmappablePolicy", "transcode", "transcode_stream",
    "SegmentSession", "SegmentResult", "SegmentOutcome", "SegmentPublication",
    "SegmentFramingError", "transcode_segments", "transcode_segment_stream",
]
