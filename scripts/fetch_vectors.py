"""Download the test vector files that are not committed, and check their SHA-256.

    python scripts/fetch_vectors.py

Reads tests/vectors/manifest.json. A file is written only if its hash matches.
"""

import hashlib
import json
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "tests" / "vectors" / "manifest.json"
MAX_BYTES = 4 * 1024 * 1024


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch(url: str) -> bytes:
    if not url.startswith("https://raw.githubusercontent.com/"):
        raise ValueError(f"unexpected source: {url}")
    with urllib.request.urlopen(url, timeout=60) as response:
        data: bytes = response.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError(f"file too large: {url}")
    return data


def main() -> int:
    failed = 0
    for entry in json.loads(MANIFEST.read_text())["files"]:
        if entry["vendored"]:
            continue
        path = ROOT / entry["path"]
        if path.is_file() and digest(path.read_bytes()) == entry["sha256"]:
            continue
        try:
            data = fetch(entry["url"])
            if digest(data) != entry["sha256"]:
                raise ValueError(f"SHA-256 mismatch for {entry['url']}")
        except (OSError, ValueError) as error:
            print(f"FAILED {entry['path']}: {error}", file=sys.stderr)
            failed += 1
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        print(f"fetched {entry['path']}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
