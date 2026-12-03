"""Negative source-integrity checks; never modify the registered source tree."""
import argparse
import hashlib
import json
from pathlib import Path
import tempfile

from campaign import verify_export, write_json, utc


def main(root):
    root = root.resolve()
    temporary_root = root / "harness-negative-checks"
    temporary_root.mkdir(exist_ok=True)
    outcomes = []
    with tempfile.TemporaryDirectory(prefix="owned-", dir=temporary_root) as name:
        case = Path(name).resolve()
        # Constrain the target before TemporaryDirectory performs recursive cleanup.
        if not case.is_relative_to(temporary_root.resolve()):
            raise RuntimeError("Temporary cleanup target escaped campaign")
        (case / "sources/B").mkdir(parents=True)
        path = case / "sources/B/fixture.txt"
        original = b"registered-source\n"
        path.write_bytes(original)
        (case / "sources/B-file-manifest.sha256").write_text(hashlib.sha256(original).hexdigest() + "  fixture.txt\n")
        assert verify_export(case), "Valid fixture rejected"
        outcomes.append({"assertion": "registered file accepted", "status": "PASS"})
        path.write_bytes(original + b"x")
        assert not verify_export(case), "One-byte tamper was accepted"
        outcomes.append({"assertion": "one-byte tamper rejected before deployment", "status": "PASS"})
        path.unlink()
        assert not verify_export(case), "Missing source was accepted"
        outcomes.append({"assertion": "missing source rejected before deployment", "status": "PASS"})
    assert verify_export(root), "Real candidate source changed during checks"
    result = {"status": "PASS", "time_utc": utc(), "assertions": outcomes,
              "scope": "SYS-01 source preflight subcase; binary/A rebuild qualification remains separate"}
    write_json(root / "source-negative-checks.json", result)
    print(json.dumps(result))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True, type=Path)
    main(parser.parse_args().root)
