"""Target encoding profiles and conversion errors."""

from dataclasses import dataclass
from enum import Enum

from glyphferry.input.profile import Encoding


class UnmappablePolicy(str, Enum):
    STRICT = "strict"
    REPLACE = "replace"


@dataclass(frozen=True, slots=True)
class OutputProfile:
    encoding: Encoding = Encoding.UTF8
    preamble: bool = False
    unmappable: UnmappablePolicy = UnmappablePolicy.STRICT
    close_shift: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.encoding, Encoding):
            raise TypeError("encoding must be an Encoding")
        if type(self.preamble) is not bool or type(self.close_shift) is not bool:
            raise TypeError("preamble and close_shift must be bool")
        if self.preamble and self.encoding is Encoding.SHIFTLOG:
            raise ValueError("shiftlog has no preamble")
        if not isinstance(self.unmappable, UnmappablePolicy):
            raise TypeError("unmappable must be an UnmappablePolicy")
