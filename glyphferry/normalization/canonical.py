"""Incremental Unicode normalization with exact contributing byte intervals."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from functools import lru_cache
from unicodedata import combining, normalize, unidata_version

from glyphferry.spans.model import Scalar, union


class NormalForm(str, Enum):
    NONE = "none"
    NFC = "NFC"
    NFD = "NFD"
    NFKC = "NFKC"
    NFKD = "NFKD"

    @property
    def composed(self) -> bool:
        return self in (NormalForm.NFC, NormalForm.NFKC)

    @property
    def compatibility(self) -> bool:
        return self in (NormalForm.NFKC, NormalForm.NFKD)


@dataclass(frozen=True, slots=True)
class NormalizationProfile:
    form: NormalForm = NormalForm.NFC
    unit_limit: int | None = 65536

    def __post_init__(self) -> None:
        if not isinstance(self.form, NormalForm):
            raise TypeError("form must be a NormalForm")
        if self.unit_limit is not None:
            if type(self.unit_limit) is not int or self.unit_limit < 1:
                raise ValueError("unit limit must be positive or None")


class NormalizationLimit(ValueError):
    def __init__(self, limit: int, atom: Scalar) -> None:
        self.limit = limit
        self.atom = atom
        super().__init__(f"normalization unit exceeds {limit} atoms at {atom.origins}")


@dataclass(frozen=True, slots=True)
class NormalizationStats:
    received: int
    decomposed: int
    emitted: int
    flushes: int
    high_water: int


@dataclass(frozen=True, slots=True)
class NormalizerState:
    """An unclosed normalization unit with its absolute source origins."""

    atoms: tuple[Scalar, ...]
    stats: NormalizationStats

    def __post_init__(self) -> None:
        if type(self.atoms) is not tuple or any(
            not isinstance(atom, Scalar) for atom in self.atoms
        ):
            raise TypeError("normalizer state atoms must be Scalars")
        if not isinstance(self.stats, NormalizationStats):
            raise TypeError("normalizer state requires NormalizationStats")
        if self.stats.high_water < len(self.atoms):
            raise ValueError("normalization high water is below the pending unit")


@lru_cache(maxsize=4096)
def _decompose(compatibility: bool, char: str) -> str:
    return normalize("NFKD" if compatibility else "NFD", char)


@lru_cache(maxsize=4096)
def _compose(left: str, right: str) -> str | None:
    pair = normalize("NFC", left + right)
    return pair if len(pair) == 1 else None


def _joined(left: Scalar, right: Scalar, char: str) -> Scalar:
    return Scalar(char, union((*left.origins, *right.origins)))


def _ordered(atoms: list[Scalar]) -> list[Scalar]:
    # Every buffered unit has at most one starter, in its first position.
    # Stable sorting preserves equal combining class order.
    return sorted(atoms, key=lambda item: combining(item.char))


def _composed(ordered: list[Scalar]) -> list[Scalar]:
    result: list[Scalar] = []
    starter: int | None = None
    previous_class = 0
    for atom in ordered:
        current_class = combining(atom.char)
        if starter is not None and (previous_class == 0 or previous_class < current_class):
            head = result[starter]
            composite = _compose(head.char, atom.char)
            if composite is not None:
                result[starter] = _joined(head, atom, composite)
                continue
        if current_class == 0:
            starter = len(result)
        result.append(atom)
        previous_class = current_class
    return result


class Normalizer:
    """Hold a canonical unit until future input cannot modify it."""

    unicode_version = unidata_version

    def __init__(self, profile: NormalizationProfile) -> None:
        self.profile = profile
        self._atoms: list[Scalar] = []
        self._closed = False
        self._received = 0
        self._decomposed = 0
        self._emitted = 0
        self._flushes = 0
        self._peak = 0

    @classmethod
    def restore(cls, profile: NormalizationProfile, state: NormalizerState) -> "Normalizer":
        if not isinstance(state, NormalizerState):
            raise TypeError("expected a NormalizerState")
        limit = profile.unit_limit
        if limit is not None and len(state.atoms) > limit:
            raise ValueError(f"normalization unit exceeds {limit} atoms")
        normalizer = cls(profile)
        normalizer._atoms = list(state.atoms)
        normalizer._received = state.stats.received
        normalizer._decomposed = state.stats.decomposed
        normalizer._emitted = state.stats.emitted
        normalizer._flushes = state.stats.flushes
        normalizer._peak = state.stats.high_water
        return normalizer

    def snapshot(self) -> NormalizerState:
        return NormalizerState(tuple(self._atoms), self.stats)

    @property
    def pending_count(self) -> int:
        return len(self._atoms)

    @property
    def stats(self) -> NormalizationStats:
        return NormalizationStats(
            self._received, self._decomposed, self._emitted, self._flushes, self._peak
        )

    def _canonical(self) -> list[Scalar]:
        result = _ordered(self._atoms)
        if self.profile.form.composed:
            result = _composed(result)
        return result

    def _emit(self, result: list[Scalar]) -> tuple[Scalar, ...]:
        if result:
            self._emitted += len(result)
            self._flushes += 1
        return tuple(result)

    def boundary(self) -> tuple[Scalar, ...]:
        if self._closed:
            raise ValueError("normalizer is closed")
        canonical = self._canonical()
        self._atoms.clear()
        return self._emit(canonical)

    def _append(self, atom: Scalar) -> None:
        limit = self.profile.unit_limit
        if limit is not None and len(self._atoms) >= limit:
            raise NormalizationLimit(limit, atom)
        self._atoms.append(atom)
        self._peak = max(self._peak, len(self._atoms))

    def _push_atom(self, atom: Scalar) -> tuple[Scalar, ...]:
        if combining(atom.char) or not self._atoms:
            self._append(atom)
            return ()
        canonical = self._canonical()
        if self.profile.form.composed and len(canonical) == 1:
            head = canonical[0]
            composite = _compose(head.char, atom.char) if combining(head.char) == 0 else None
            if composite is not None:
                self._atoms[:] = [_joined(head, atom, composite)]
                return ()
        self._atoms.clear()
        self._append(atom)
        return self._emit(canonical)

    def push(self, scalar: Scalar) -> tuple[Scalar, ...]:
        if self._closed:
            raise ValueError("normalizer is closed")
        self._received += 1
        if self.profile.form is NormalForm.NONE:
            self._decomposed += 1
            self._emitted += 1
            return (scalar,)
        emitted: list[Scalar] = []
        for char in _decompose(self.profile.form.compatibility, scalar.char):
            self._decomposed += 1
            emitted.extend(self._push_atom(Scalar(char, scalar.origins)))
        return tuple(emitted)

    def finish(self) -> tuple[Scalar, ...]:
        result = self.boundary()
        self._closed = True
        return result
