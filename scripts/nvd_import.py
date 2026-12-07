"""Load NVD CVE files (API 2.0 JSON, plain or .gz, e.g. the yearly nvdcve-2.0-YYYY.json.gz feeds)
from local disk into the shared reference tables. Nothing is downloaded.

    python scripts/nvd_import.py /data/nvd/nvdcve-2.0-2025.json.gz [more files or a directory]

Each file is loaded in its own transaction and recorded with its SHA-256; a file already loaded is
skipped unless --force is given. With --rematch every tenant is queued for finding re-matching,
which the worker then runs inside each tenant's own scope.
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from apps.api.settings import get_settings  # noqa: E402
from packages.connectors.nvd_bulk import NvdFileError, import_file  # noqa: E402
from packages.core.db import get_engine, rows, tenant_conn  # noqa: E402
from packages.core.outbox import enqueue  # noqa: E402


def collect(paths: list[str]) -> list[Path]:
    out: list[Path] = []
    for p in map(Path, paths):
        out.extend(sorted(x for x in p.iterdir() if x.name.endswith((".json", ".json.gz"))) if p.is_dir() else [p])
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--force", action="store_true", help="re-apply a file that was already loaded")
    ap.add_argument("--rematch", action="store_true", help="queue finding re-matching for every tenant")
    args = ap.parse_args(argv)
    s = get_settings()
    engine = get_engine(s.database_url)
    ok, changed = True, False
    for path in collect(args.paths):
        try:
            with engine.begin() as conn:
                report = import_file(conn, path, force=args.force)
        except (NvdFileError, OSError, UnicodeDecodeError, EOFError) as e:
            report, ok = {"file": path.name, "status": "failed", "error": f"{type(e).__name__}: {e}"}, False
        changed = changed or report.get("upserted", 0) > 0
        print(json.dumps(report, sort_keys=True))
    if args.rematch and changed:
        with get_engine(s.database_admin_url).connect() as c:
            tenants = [str(t["id"]) for t in rows(c, "SELECT id FROM tenants ORDER BY slug")]
        for tid in tenants:
            with tenant_conn(engine, tid) as c:
                enqueue(c, tid, "findings.match", dedup_key="findings.match")
        print(json.dumps({"rematch_queued_for_tenants": len(tenants)}))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
