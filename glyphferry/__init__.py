"""GlyphFerry byte-oriented log transcoding library."""

from glyphferry.encoder import OutputProfile, UnmappablePolicy
from glyphferry.input import Encoding, InputProfile, MarkerPolicy
from glyphferry.normalization import NewlineMode, NormalForm, NormalizationProfile
from glyphferry.session import MalformedPolicy, Session, SessionConfig, transcode, transcode_stream
from glyphferry.session.correction import (
    Correction,
    CorrectionError,
    CorrectionLimits,
    CorrectionReceipt,
    CorrectedLog,
    apply_correction,
    audit_correction,
    build_correction,
    correct_archive,
    install_correction,
    load_correction,
    load_corrected,
    publish_correction,
    read_corrected_archive,
    read_correction,
    save_correction,
    write_correction,
)
from glyphferry.spans import ByteRange

__all__ = [
    "ByteRange", "Correction", "CorrectionError", "CorrectionLimits", "CorrectionReceipt",
    "CorrectedLog", "Encoding", "InputProfile", "MalformedPolicy", "MarkerPolicy",
    "NewlineMode", "NormalForm", "NormalizationProfile", "OutputProfile", "Session",
    "SessionConfig", "UnmappablePolicy", "apply_correction", "audit_correction",
    "build_correction", "correct_archive", "install_correction", "load_correction",
    "load_corrected", "publish_correction", "read_corrected_archive", "read_correction",
    "save_correction", "transcode", "transcode_stream", "write_correction",
]
