"""Preserve counters and validate progress supplied to a log ingestion host."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Iterable

from glyphferry.session.engine import Progress, RunState
from glyphferry.spans.model import ByteRange, union


class Advance(str, Enum):
    INPUT = "input"
    CLASSIFICATION = "classification"
    COMMITTED = "committed"
    TARGET = "target"
    NORMALIZATION = "normalization"
    TERMINAL = "terminal"


@dataclass(frozen=True, slots=True)
class Transition:
    index: int
    state: RunState
    input: ByteRange
    classified: ByteRange
    committed: ByteRange
    target: ByteRange
    normalization_before: int
    normalization_after: int
    advances: tuple[Advance, ...]

    @property
    def active_work(self) -> bool:
        return any(item is not Advance.TERMINAL for item in self.advances)


@dataclass(frozen=True, slots=True)
class ProgressSummary:
    state: RunState
    observations: int
    changes: int
    maximum_unclassified: int
    maximum_uncommitted: int
    normalization_high_water: int
    accepted_without_commit: tuple[ByteRange, ...]
    last: Progress


_EMPTY = Progress(RunState.ACTIVE, 0, 0, 0, 0, 0)


def _check(progress: Progress) -> None:
    if not isinstance(progress.state, RunState):
        raise ValueError("unknown stream state")
    counters = (
        progress.input_seen, progress.input_classified, progress.output_committed,
        progress.target_accepted, progress.normalization_pending,
    )
    if any(type(counter) is not int or counter < 0 for counter in counters):
        raise ValueError("progress counters must be nonnegative integers")
    if progress.input_classified > progress.input_seen:
        raise ValueError("classified source moved past supplied source")
    if progress.output_committed > progress.target_accepted:
        raise ValueError("committed target moved past accepted target")
    if progress.state is RunState.FINISHED and (
        progress.input_classified != progress.input_seen
        or progress.output_committed != progress.target_accepted
        or progress.normalization_pending
    ):
        raise ValueError("finished session has outstanding work")


def compare_progress(previous: Progress, current: Progress, *, index: int = 0) -> Transition:
    _check(previous)
    _check(current)
    if previous.state is not RunState.ACTIVE and current != previous:
        raise ValueError("terminal progress changed")
    pairs = (
        (previous.input_seen, current.input_seen, Advance.INPUT),
        (previous.input_classified, current.input_classified, Advance.CLASSIFICATION),
        (previous.output_committed, current.output_committed, Advance.COMMITTED),
        (previous.target_accepted, current.target_accepted, Advance.TARGET),
    )
    if any(before > after for before, after, _ in pairs):
        raise ValueError("progress moved backwards")
    advances = [kind for before, after, kind in pairs if before < after]
    norm = (previous.normalization_pending, current.normalization_pending)
    if norm[0] != norm[1]:
        advances.append(Advance.NORMALIZATION)
    if previous.state != current.state:
        advances.append(Advance.TERMINAL)
    return Transition(
        index,
        current.state,
        *(ByteRange(before, after) for before, after, _ in pairs),
        *norm,
        tuple(advances),
    )


class ProgressMonitor:
    """Summarize sampled progress; retain a bounded history of observed transitions."""

    def __init__(self, *, history: int = 256) -> None:
        if type(history) is not int or history < 0:
            raise ValueError("history bound must be nonnegative")
        from collections import deque

        self._recent = deque(maxlen=history)
        self._last = _EMPTY
        self._observed = 0
        self._changes = 0
        self._source_gap = 0
        self._target_gap = 0
        self._peak = 0
        self._terminal_gap: tuple[ByteRange, ...] = ()

    def observe(self, progress: Progress) -> Transition:
        transition = compare_progress(self._last, progress, index=self._observed)
        self._observed += 1
        if transition.advances:
            self._changes += 1
        self._recent.append(transition)
        input_gap = progress.input_seen - progress.input_classified
        output_gap = progress.target_accepted - progress.output_committed
        self._source_gap = max(self._source_gap, input_gap)
        self._target_gap = max(self._target_gap, output_gap)
        self._peak = max(self._peak, progress.normalization_pending)
        if progress.state is RunState.FAILED and output_gap:
            self._terminal_gap = union((ByteRange(progress.output_committed, progress.target_accepted),))
        self._last = progress
        return transition

    @property
    def recent(self) -> tuple[Transition, ...]:
        return tuple(self._recent)

    def summary(self) -> ProgressSummary:
        return ProgressSummary(
            self._last.state, self._observed, self._changes, self._source_gap, self._target_gap,
            self._peak, self._terminal_gap, self._last,
        )


def summarize_progress(samples: Iterable[Progress]) -> ProgressSummary:
    monitor = ProgressMonitor(history=0)
    for sample in samples:
        monitor.observe(sample)
    return monitor.summary()
