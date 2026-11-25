"""Target byte encoding and sink primitives."""

from glyphferry.encoder.profile import OutputProfile, UnmappablePolicy
from glyphferry.encoder.sink import PartialWrite, TargetSink
from glyphferry.encoder.writer import TargetEncoder, TargetEncodingError

__all__ = [
    "OutputProfile",
    "PartialWrite",
    "TargetEncoder",
    "TargetEncodingError",
    "TargetSink",
    "UnmappablePolicy",
]
