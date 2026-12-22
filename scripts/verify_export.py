"""Verify an evidence export bundle: every file hash against the manifest, and the manifest's HMAC with the key.
Usage: python scripts/verify_export.py bundle.zip --key KEY

Exit 0: files and HMAC match. Exit 1: a problem was found. Exit 2: no key was given, so only the files were compared
with the manifest inside the same archive, which is not a pass. The HMAC uses a shared key: it shows the bundle was made
by someone holding that key, not by whom."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from packages.core.cases import verify_bundle  # noqa: E402

if __name__ == "__main__":
    key = sys.argv[sys.argv.index("--key") + 1] if "--key" in sys.argv else None
    result = verify_bundle(Path(sys.argv[1]).read_bytes(), key)
    print(json.dumps(result, indent=1))
    sys.exit(0 if result["ok"] is True else 2 if result["ok"] is None else 1)
