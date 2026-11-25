"""Measure the effects of changing normalization policy on decoded log text."""

from __future__ import annotations

from dataclasses import dataclass
from unicodedata import combining, name

from glyphferry.normalization.canonical import (
    NormalizationProfile, NormalizationStats, Normalizer,
)
from glyphferry.spans.model import ByteRange, Scalar, union


@dataclass(frozen=True, slots=True)
class NormalizedRegion:
    input: tuple[Scalar, ...]
    output: tuple[Scalar, ...]
    origin: tuple[ByteRange, ...]
    stats: NormalizationStats

    @property
    def requested(self) -> str:
        return "".join(item.char for item in self.input)

    @property
    def rendered(self) -> str:
        return "".join(item.char for item in self.output)


@dataclass(frozen=True, slots=True)
class CharacterDescription:
    value: str
    codepoint: str
    name: str
    combining_class: int
    source: tuple[ByteRange, ...]


@dataclass(frozen=True, slots=True)
class NormalizationComparison:
    previous: tuple[CharacterDescription, ...]
    current: tuple[CharacterDescription, ...]
    unchanged_prefix: int
    unchanged_suffix: int

    @property
    def changed(self) -> bool:
        return bool(self.previous or self.current)


def describe(scalar: Scalar) -> CharacterDescription:
    value = scalar.char
    return CharacterDescription(
        value, f"U+{ord(value):04X}", name(value, "<unnamed>"), combining(value), scalar.origins
    )


def normalize_regions(
    regions: tuple[tuple[Scalar, ...], ...], profile: NormalizationProfile,
) -> tuple[NormalizedRegion, ...]:
    """Apply explicit stable boundaries supplied by already classified log records."""
    reports = []
    last_end = 0
    for region in regions:
        origins = union(origin for item in region for origin in item.origins)
        if origins and origins[0].start < last_end:
            raise ValueError("normalization regions must be ordered and disjoint")
        if origins:
            last_end = origins[-1].end
        normalizer = Normalizer(profile)
        result = []
        for scalar in region:
            result.extend(normalizer.push(scalar))
        result.extend(normalizer.finish())
        if union(origin for item in result for origin in item.origins) != origins:
            raise AssertionError("normalization changed the set of contributing bytes")
        reports.append(NormalizedRegion(tuple(region), tuple(result), origins, normalizer.stats))
    return tuple(reports)


def compare_region(
    before: NormalizedRegion, after: NormalizedRegion,
) -> NormalizationComparison:
    if before.input != after.input:
        raise ValueError("normalization comparison requires equal original scalars")
    left = before.output
    right = after.output
    shared = min(len(left), len(right))
    prefix = 0
    while prefix < shared and left[prefix] == right[prefix]:
        prefix += 1
    suffix = 0
    while prefix + suffix < shared and left[len(left) - suffix - 1] == right[len(right) - suffix - 1]:
        suffix += 1
    previous = tuple(describe(item) for item in left[prefix:len(left) - suffix])
    current = tuple(describe(item) for item in right[prefix:len(right) - suffix])
    return NormalizationComparison(previous, current, prefix, suffix)
