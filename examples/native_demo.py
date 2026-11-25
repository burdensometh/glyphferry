"""Show bytes, trace and archived roundtrip for fixed local samples."""

from io import BytesIO
import json
from pathlib import Path

from glyphferry import (
    ByteRange, Encoding, InputProfile, MalformedPolicy, OutputProfile, SessionConfig, transcode,
)
from glyphferry.session.archive import Archive, read_archive, write_archive
from glyphferry.session.audit import audit_archive


def main() -> None:
    fixture = Path(__file__).resolve().parents[1] / "samples" / "controlled.json"
    samples = json.loads(fixture.read_text(encoding="utf-8"))
    profiles = {
        "utf16le": SessionConfig(target=OutputProfile(Encoding.UTF8)),
        "shiftlog": SessionConfig(source=InputProfile(Encoding.SHIFTLOG)),
        "bad_utf8": SessionConfig(malformed=MalformedPolicy.SKIP),
    }
    for name, profile in profiles.items():
        source = bytes.fromhex(samples[name])
        run = transcode((bytes([value]) for value in source), profile)
        archive = BytesIO()
        write_archive(archive, Archive(profile, run))
        checked = read_archive(BytesIO(archive.getvalue()))
        audit = audit_archive(checked, cuts=(1,) * len(source))
        assert audit.ok, audit.issues
        expected = {
            "utf16le": "α\nÀ\u0315".encode(),
            "shiftlog": "αβ\nA\x1bZ".encode(),
            "bad_utf8": b"AB\n",
        }
        assert run.target == expected[name]
        mapped = run.trace().from_output(ByteRange(0, len(run.target)))
        bounds = [[item.start, item.end] for item in mapped.origins]
        print(f"{name} target={run.target.hex()} origins={bounds} audited={audit.ok}")


if __name__ == "__main__":
    main()
