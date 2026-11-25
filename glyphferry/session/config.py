"""Session options and stable profile interchange."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

from glyphferry.encoder.profile import OutputProfile, UnmappablePolicy
from glyphferry.input.profile import Encoding, InputProfile, MarkerPolicy
from glyphferry.normalization.canonical import NormalForm, NormalizationProfile
from glyphferry.normalization.newlines import NewlineMode


class MalformedPolicy(str, Enum):
    STRICT = "strict"
    REPLACE = "replace"
    SKIP = "skip"


@dataclass(frozen=True, slots=True)
class SessionConfig:
    source: InputProfile = InputProfile()
    target: OutputProfile = OutputProfile()
    normalization: NormalizationProfile = NormalizationProfile()
    newline: NewlineMode = NewlineMode.PRESERVE
    malformed: MalformedPolicy = MalformedPolicy.STRICT

    def __post_init__(self) -> None:
        pairs = (
            (self.source, InputProfile),
            (self.target, OutputProfile),
            (self.normalization, NormalizationProfile),
            (self.newline, NewlineMode),
            (self.malformed, MalformedPolicy),
        )
        for value, kind in pairs:
            if not isinstance(value, kind):
                raise TypeError(f"expected {kind.__name__}")

    def as_dict(self) -> dict[str, Any]:
        source = self.source
        target = self.target
        norm = self.normalization
        return {
            "source": {
                "encoding": None if source.encoding is None else source.encoding.value,
                "fallback": source.fallback.value,
                "marker": source.marker.value,
            },
            "target": {
                "encoding": target.encoding.value,
                "preamble": target.preamble,
                "unmappable": target.unmappable.value,
                "close_shift": target.close_shift,
            },
            "normalization": {"form": norm.form.value, "unit_limit": norm.unit_limit},
            "newline": self.newline.value,
            "malformed": self.malformed.value,
        }

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> SessionConfig:
        def body(part, keys):
            if not isinstance(part, dict) or set(part) != set(keys):
                raise ValueError(f"invalid profile fields, expected {keys}")
            return part

        body(value, ("source", "target", "normalization", "newline", "malformed"))
        source = body(value["source"], ("encoding", "fallback", "marker"))
        target = body(value["target"], ("encoding", "preamble", "unmappable", "close_shift"))
        norm = body(value["normalization"], ("form", "unit_limit"))
        return cls(
            source=InputProfile(
                encoding=Encoding(source["encoding"]) if source["encoding"] is not None else None,
                fallback=Encoding(source["fallback"]),
                marker=MarkerPolicy(source["marker"]),
            ),
            target=OutputProfile(
                encoding=Encoding(target["encoding"]),
                preamble=target["preamble"],
                unmappable=UnmappablePolicy(target["unmappable"]),
                close_shift=target["close_shift"],
            ),
            normalization=NormalizationProfile(NormalForm(norm["form"]), norm["unit_limit"]),
            newline=NewlineMode(value["newline"]),
            malformed=MalformedPolicy(value["malformed"]),
        )
