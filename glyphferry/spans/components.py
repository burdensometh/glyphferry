"""Find bipartite source/target components in the provenance relation."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from enum import Enum
from typing import Iterable

from glyphferry.spans.index import SpanIndex
from glyphferry.spans.model import ByteRange, OutputEvent, SourceEvent, union


class Direction(str, Enum):
    SOURCE = "source"
    TARGET = "target"


@dataclass(frozen=True, slots=True)
class ProvenanceComponent:
    source: tuple[SourceEvent, ...]
    target: tuple[OutputEvent, ...]

    @property
    def source_extents(self) -> tuple[ByteRange, ...]:
        return union(item.extent for item in self.source)

    @property
    def target_extents(self) -> tuple[ByteRange, ...]:
        return union(item.extent for item in self.target)

    @property
    def aliases(self) -> bool:
        return len(self.source) != 1 or len(self.target) != 1

    @property
    def has_source_holes(self) -> bool:
        return len(self.source_extents) > 1

    @property
    def has_target_holes(self) -> bool:
        return len(self.target_extents) > 1


class ComponentLimit(ValueError):
    def __init__(self, visit_limit: int) -> None:
        self.visit_limit = visit_limit
        super().__init__(f"provenance walk exceeded {visit_limit} events")


class ComponentWalker:
    """Explore exact relations without assuming source order equals target order."""

    def __init__(self, index: SpanIndex, *, visit_limit: int = 1_000_000) -> None:
        if type(visit_limit) is not int or visit_limit < 1:
            raise ValueError("visit limit must be a positive integer")
        self.index = index
        self.visit_limit = visit_limit

    def _walk(
        self,
        roots: Iterable[SourceEvent | OutputEvent],
        source_seen: set[SourceEvent],
        target_seen: set[OutputEvent],
    ) -> ProvenanceComponent:
        todo = deque()
        source: list[SourceEvent] = []
        target: list[OutputEvent] = []

        def enqueue(event: SourceEvent | OutputEvent) -> None:
            if isinstance(event, SourceEvent):
                if event in source_seen:
                    return
                source_seen.add(event)
                source.append(event)
            else:
                if event in target_seen:
                    return
                target_seen.add(event)
                target.append(event)
            if len(source) + len(target) > self.visit_limit:
                raise ComponentLimit(self.visit_limit)
            todo.append(event)

        for initial in roots:
            enqueue(initial)
        while todo:
            current = todo.popleft()
            related = (
                self.index.children(current) if isinstance(current, SourceEvent)
                else self.index.parents(current)
            )
            for item in related:
                enqueue(item)
        return ProvenanceComponent(
            tuple(sorted(source, key=lambda item: item.extent)),
            tuple(sorted(target, key=lambda item: item.extent)),
        )

    def connected_to(self, direction: Direction, span: ByteRange) -> ProvenanceComponent:
        if direction is Direction.SOURCE:
            roots = self.index.source.overlapping(span)
        elif direction is Direction.TARGET:
            roots = self.index.output.overlapping(span)
        else:
            raise TypeError("expected provenance query direction")
        return self._walk(roots, set(), set())

    def components(self) -> Iterable[ProvenanceComponent]:
        source_seen: set[SourceEvent] = set()
        target_seen: set[OutputEvent] = set()
        for event in self.index.source.events:
            if event not in source_seen:
                yield self._walk((event,), source_seen, target_seen)
        for event in self.index.output.events:
            if event not in target_seen:
                yield self._walk((event,), source_seen, target_seen)
