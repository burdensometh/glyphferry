"""Conversion sessions and blocking stream adapters."""

from glyphferry.session.config import MalformedPolicy, SessionConfig
from glyphferry.session.engine import Session, SourceDecodingError, transcode
from glyphferry.session.segments import (
    SegmentFramingError,
    SegmentOutcome,
    SegmentPublication,
    SegmentResult,
    SegmentSession,
    SegmentFormatError,
    SegmentProtocolError,
    transcode_segment,
    transcode_segment_stream,
    transcode_segments,
)
from glyphferry.session.stream import StreamFailure, StreamOptions, transcode_stream

__all__ = [
    "MalformedPolicy", "Session", "SessionConfig", "SourceDecodingError",
    "StreamFailure", "StreamOptions", "transcode", "transcode_stream",
    "SegmentFramingError", "SegmentFormatError", "SegmentProtocolError",
    "SegmentOutcome", "SegmentPublication", "SegmentResult", "SegmentSession",
    "transcode_segment", "transcode_segment_stream", "transcode_segments",
]
