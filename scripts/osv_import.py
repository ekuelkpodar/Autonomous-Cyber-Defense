"""Load OSV-schema advisory files from local disk into the shared reference tables. Nothing is
downloaded.

    python scripts/osv_import.py /data/osv/PyPI-all.zip [more files, archives or directories]

A path can be one record (.json), a list of records, a {"vulns": [...]} document, a .zip of
records (as OSV publishes per ecosystem) or a directory of those. Each path is loaded in its own
transaction and recorded with its SHA-256; a path already loaded is skipped unless --force is
given. With --rematch every tenant is queued for finding re-matching, which the worker then runs
inside each tenant's own scope.
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from apps.api.settings import get_settings  # noqa: E402
from packages.connectors.osv import OsvFileError, import_path  # noqa: E402
from packages.core.db import get_engine, rows, tenant_conn  # noqa: E402
from packages.core.outbox import enqueue  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--force", action="store_true", help="re-apply a path that was already loaded")
    ap.add_argument("--rematch", action="store_true", help="queue finding re-matching for every tenant")
    args = ap.parse_args(argv)
    s = get_settings()
    engine = get_engine(s.database_url)
    ok, changed = True, False
    for path in map(Path, args.paths):
        try:
            with engine.begin() as conn:
                report = import_path(conn, path, force=args.force)
        except (OsvFileError, OSError) as e:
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
