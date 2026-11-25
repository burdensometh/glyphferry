"""Verify captured target bytes against an independently supplied byte stream."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from typing import BinaryIO

from glyphferry.input.chunks import read_chunks
from glyphferry.session.archive import Archive, validate_structure
from glyphferry.spans.evidence import ByteDisagreement, first_disagreement
from glyphferry.spans.index import OutputProjection
from glyphferry.spans.model import ByteRange


@dataclass(frozen=True, slots=True)
class ObservedTarget:
    size: int
    sha256: str
    difference: ByteDisagreement | None
    expected_relation: OutputProjection | None

    @property
    def equal(self) -> bool:
        return self.difference is None


def _detect(
    expected: bytes,
    block: bytes,
    position: int,
    context: int,
) -> ByteDisagreement | None:
    if position >= len(expected):
        return ByteDisagreement(
            ByteRange(position, position + min(context, len(block))), b"", block[:context]
        )
    difference = first_disagreement(expected[position:position + len(block)], block, context=context)
    if difference is None:
        return None
    return ByteDisagreement(difference.span.shift(position), difference.expected, difference.actual)


def verify_target_stream(
    archive: Archive,
    target: BinaryIO,
    *,
    block_size: int = 65536,
    context: int = 16,
) -> ObservedTarget:
    """Hash the whole observed stream, even after finding a mismatch."""
    if type(context) is not int or context < 1:
        raise ValueError("context must be a positive integer")
    validate_structure(archive)
    digest = sha256()
    actual_size = 0
    difference = None
    expected = archive.result.target
    for chunk in read_chunks(target, block_size=block_size):
        digest.update(chunk.data)
        actual_size = chunk.extent.end
        if difference is None:
            difference = _detect(expected, chunk.data, chunk.extent.start, context)
    if difference is None and actual_size < len(expected):
        end = min(actual_size + context, len(expected))
        difference = ByteDisagreement(ByteRange(actual_size, end), expected[actual_size:end], b"")
    projection = None
    if difference is not None:
        overlap = ByteRange(0, len(expected)).intersection(difference.span)
        if overlap is not None:
            projection = archive.index().from_output(overlap)
    return ObservedTarget(actual_size, digest.hexdigest(), difference, projection)
