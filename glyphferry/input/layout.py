"""Read and write the collector's human-readable record layout format."""

from __future__ import annotations

import json
from typing import TextIO

from glyphferry.input.profile import Encoding
from glyphferry.input.records import Record, RecordLayout
from glyphferry.spans.model import ByteRange


_FORMAT = "glyphferry-records/1"


class LayoutError(ValueError):
    def __init__(self, line: int, reason: str) -> None:
        self.line = line
        super().__init__(f"layout line {line}: {reason}")


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate field {key}")
        result[key] = value
    return result


def _record(line: str, cursor: int) -> Record:
    value = json.loads(line, object_pairs_hook=_object)
    if type(value) is not dict or set(value) != {"name", "size", "encoding", "sha256"}:
        raise ValueError("expected name, size, encoding and sha256")
    size = value["size"]
    if type(size) is not int or size < 0:
        raise ValueError("record size is not a nonnegative integer")
    encoding = None if value["encoding"] is None else Encoding(value["encoding"])
    return Record(value["name"], ByteRange(cursor, cursor + size), encoding, value["sha256"])


def read_layout(
    stream: TextIO, *, max_records: int = 1_000_000, max_line: int = 4096,
) -> RecordLayout:
    if type(max_records) is not int or max_records < 0:
        raise ValueError("invalid record count limit")
    if type(max_line) is not int or max_line < len(_FORMAT) + 1:
        raise ValueError("invalid record line limit")
    if stream.readline(max_line + 1).rstrip("\r\n") != _FORMAT:
        raise LayoutError(1, "unsupported format or missing header")
    records = []
    names = set()
    cursor = 0
    number = 1
    while True:
        line = stream.readline(max_line + 1)
        if not line:
            break
        number += 1
        if len(line) > max_line:
            raise LayoutError(number, "line exceeds configured limit")
        if len(records) == max_records:
            raise LayoutError(number, "record count exceeds configured limit")
        try:
            record = _record(line, cursor)
            if record.name in names:
                raise ValueError(f"duplicate record name {record.name!r}")
        except (TypeError, ValueError) as error:
            raise LayoutError(number, str(error)) from error
        names.add(record.name)
        records.append(record)
        cursor = record.extent.end
    return RecordLayout(tuple(records))


def write_layout(stream: TextIO, layout: RecordLayout) -> None:
    stream.write(_FORMAT + "\n")
    for record in layout.records:
        row = {
            "name": record.name,
            "size": len(record.extent),
            "encoding": None if record.encoding is None else record.encoding.value,
            "sha256": record.source_sha256,
        }
        stream.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
