"""Measure exact bytes by role using the same encoder state as target delivery."""

from dataclasses import dataclass
from typing import Iterable

from glyphferry.encoder.profile import OutputProfile
from glyphferry.encoder.writer import Encoded, TargetEncoder
from glyphferry.spans.model import OutputKind, Scalar


@dataclass(frozen=True, slots=True)
class TargetCost:
    preamble: int
    shifts: int
    payload: int
    replacement: int
    terminator: int

    @property
    def total(self) -> int:
        return self.preamble + self.shifts + self.payload + self.replacement + self.terminator


class TargetMeter:
    """Compute the actual wire cost for streaming scalars without keeping target bytes."""

    def __init__(self, profile: OutputProfile) -> None:
        self._encoder = TargetEncoder(profile)
        self._totals = dict.fromkeys(OutputKind, 0)

    def _count(self, encoded: Encoded) -> None:
        for event in encoded.events:
            self._totals[event.kind] += len(event.raw)

    @property
    def cost(self) -> TargetCost:
        return TargetCost(
            self._totals[OutputKind.PREAMBLE], self._totals[OutputKind.SHIFT],
            self._totals[OutputKind.SCALAR], self._totals[OutputKind.FALLBACK],
            self._totals[OutputKind.TERMINATOR],
        )

    def push(self, item: Scalar) -> TargetCost:
        self._count(self._encoder.push(item))
        return self.cost

    def finish(self) -> TargetCost:
        self._count(self._encoder.finish())
        return self.cost


def measure_target(scalars: Iterable[Scalar], profile: OutputProfile) -> TargetCost:
    meter = TargetMeter(profile)
    for item in scalars:
        meter.push(item)
    return meter.finish()
