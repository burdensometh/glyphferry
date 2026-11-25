"""Origin-preserving newline canonicalization ahead of Unicode normalization."""

from dataclasses import dataclass
from enum import Enum

from glyphferry.spans.model import Scalar, union


class NewlineMode(str, Enum):
    PRESERVE = "preserve"
    LF = "lf"
    CRLF = "crlf"


@dataclass(frozen=True, slots=True)
class NewlineStats:
    crlf: int
    lone_cr: int
    lone_lf: int


class NewlineFilter:
    """Recognize CRLF across source chunks and keep its complete origin."""

    def __init__(self, mode: NewlineMode) -> None:
        if not isinstance(mode, NewlineMode):
            raise TypeError("mode must be a NewlineMode")
        self.mode = mode
        self._pending: Scalar | None = None
        self._pairs = 0
        self._cr = 0
        self._lf = 0
        self._closed = False

    @property
    def stats(self) -> NewlineStats:
        return NewlineStats(self._pairs, self._cr, self._lf)

    def _render(self, raw: tuple[Scalar, ...]) -> tuple[Scalar, ...]:
        if len(raw) == 2:
            self._pairs += 1
        elif raw[0].char == "\r":
            self._cr += 1
        else:
            self._lf += 1

        if self.mode is NewlineMode.PRESERVE:
            return raw
        if self.mode is NewlineMode.CRLF and len(raw) == 2:
            return raw
        origins = union(origin for scalar in raw for origin in scalar.origins)
        if self.mode is NewlineMode.LF:
            return (Scalar("\n", origins),)
        return (Scalar("\r", origins), Scalar("\n", origins))

    def push(self, scalar: Scalar) -> tuple[Scalar, ...]:
        if self._closed:
            raise ValueError("newline filter is closed")
        previous = self._pending
        self._pending = None
        if previous is not None and scalar.char == "\n":
            return self._render((previous, scalar))
        emitted = () if previous is None else self._render((previous,))
        if scalar.char == "\r":
            self._pending = scalar
            return emitted
        if scalar.char == "\n":
            return emitted + self._render((scalar,))
        return emitted + (scalar,)

    def boundary(self) -> tuple[Scalar, ...]:
        if self._closed:
            raise ValueError("newline filter is closed")
        pending = self._pending
        self._pending = None
        return () if pending is None else self._render((pending,))

    def finish(self) -> tuple[Scalar, ...]:
        emitted = self.boundary()
        self._closed = True
        return emitted
