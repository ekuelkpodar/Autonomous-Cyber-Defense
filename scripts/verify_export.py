"""Verify an evidence export bundle: every file hash against the manifest, and optionally the
manifest HMAC signature. Usage: python scripts/verify_export.py bundle.zip [--key KEY]"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from packages.core.cases import verify_bundle  # noqa: E402

if __name__ == "__main__":
    key = sys.argv[sys.argv.index("--key") + 1] if "--key" in sys.argv else None
    result = verify_bundle(Path(sys.argv[1]).read_bytes(), key)
    print(json.dumps(result, indent=1))
    sys.exit(0 if result["ok"] else 1)
