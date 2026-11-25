"""Survey declared candidate encodings without changing a conversion profile."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from typing import Iterable

from glyphferry.decoder import EventDecoder, decoder_for
from glyphferry.input.profile import Encoding, MARKERS
from glyphferry.spans.model import ByteRange, SourceEvent, SourceKind


@dataclass(frozen=True, slots=True)
class Candidate:
    encoding: Encoding
    source_bytes: int
    marker_bytes: int
    scalar_count: int
    shift_count: int
    malformed_bytes: int
    malformed_count: int
    examples: tuple[SourceEvent, ...]
    text_sha256: str

    @property
    def clean(self) -> bool:
        return not self.malformed_count


@dataclass(frozen=True, slots=True)
class Survey:
    source_sha256: str
    candidates: tuple[Candidate, ...]

    def by_encoding(self, encoding: Encoding) -> Candidate:
        for candidate in self.candidates:
            if candidate.encoding is encoding:
                return candidate
        raise KeyError(encoding)

    @property
    def clean(self) -> tuple[Encoding, ...]:
        return tuple(candidate.encoding for candidate in self.candidates if candidate.clean)

    @property
    def equivalent(self) -> tuple[tuple[Encoding, ...], ...]:
        """Group clean candidates that produce the same Unicode scalar stream."""
        groups: dict[str, list[Encoding]] = {}
        for candidate in self.candidates:
            if candidate.clean:
                groups.setdefault(candidate.text_sha256, []).append(candidate.encoding)
        return tuple(tuple(encodings) for encodings in groups.values())

    def rank(self) -> tuple[Candidate, ...]:
        """Rank by matching markers and malformed byte count, keeping ties visible."""
        return tuple(sorted(self.candidates, key=lambda item: (
            not item.marker_bytes, item.malformed_bytes, item.malformed_count,
        )))


class _Trial:
    def __init__(self, encoding: Encoding, limit: int) -> None:
        self.encoding = encoding
        self.limit = limit
        self.marker = MARKERS.get(encoding, b"")
        self.marker_bytes = 0
        self.prefix = bytearray()
        self.decoder: EventDecoder | None = None
        self.scalars = 0
        self.shifts = 0
        self.bad_bytes = 0
        self.bad_events = 0
        self.examples: list[SourceEvent] = []
        self.text = sha256()

    def _consume(self, events: Iterable[SourceEvent]) -> None:
        for event in events:
            if event.kind is SourceKind.SCALAR:
                self.scalars += 1
                self.text.update(event.text.encode("utf-8"))
            elif event.kind is SourceKind.SHIFT:
                self.shifts += 1
            elif event.kind is SourceKind.MALFORMED:
                self.bad_bytes += len(event.extent)
                self.bad_events += 1
                if len(self.examples) < self.limit:
                    self.examples.append(event)

    def _activate(self) -> EventDecoder:
        self.marker_bytes = len(self.marker) if bytes(self.prefix) == self.marker else 0
        self.decoder = decoder_for(self.encoding, self.marker_bytes)
        return self.decoder

    def feed(self, data: bytes) -> None:
        if self.decoder is not None:
            self._consume(self.decoder.feed(data))
            return
        needed = len(self.marker) - len(self.prefix)
        self.prefix.extend(data[:needed])
        if len(self.prefix) < len(self.marker) and self.marker.startswith(self.prefix):
            return
        decoder = self._activate()
        kept = bytes(self.prefix[self.marker_bytes:])
        self.prefix.clear()
        self._consume(decoder.feed(kept + data[needed:]))

    def finish(self, source_bytes: int) -> Candidate:
        if self.decoder is None:
            decoder = self._activate()
            self._consume(decoder.feed(bytes(self.prefix)))
            self.prefix.clear()
        self._consume(self.decoder.finish())
        if self.decoder.offset != source_bytes:
            raise AssertionError("candidate classification did not cover survey input")
        return Candidate(
            self.encoding, source_bytes, self.marker_bytes, self.scalars, self.shifts,
            self.bad_bytes, self.bad_events, tuple(self.examples), self.text.hexdigest(),
        )


class EncodingSurvey:
    """Gather comparable evidence for a fixed caller-supplied set of encodings."""

    def __init__(self, encodings: Iterable[Encoding], *, examples: int = 10) -> None:
        options = tuple(encodings)
        if not options or any(not isinstance(item, Encoding) for item in options):
            raise ValueError("survey requires declared source encodings")
        if len(set(options)) != len(options):
            raise ValueError("survey encodings must be distinct")
        if type(examples) is not int or examples < 0:
            raise ValueError("example limit must be nonnegative")
        self._trials = tuple(_Trial(encoding, examples) for encoding in options)
        self._hash = sha256()
        self._position = 0
        self._closed = False

    @property
    def extent(self) -> ByteRange:
        return ByteRange(0, self._position)

    def feed(self, data: bytes) -> None:
        if self._closed:
            raise ValueError("survey is closed")
        if not isinstance(data, bytes):
            raise TypeError("survey chunks must be bytes")
        for trial in self._trials:
            trial.feed(data)
        self._hash.update(data)
        self._position += len(data)

    def finish(self) -> Survey:
        if self._closed:
            raise ValueError("survey is closed")
        candidates = tuple(trial.finish(self._position) for trial in self._trials)
        self._closed = True
        return Survey(self._hash.hexdigest(), candidates)


def survey(
    chunks: Iterable[bytes], encodings: Iterable[Encoding], *, examples: int = 10,
) -> Survey:
    run = EncodingSurvey(encodings, examples=examples)
    for data in chunks:
        run.feed(data)
    return run.finish()
