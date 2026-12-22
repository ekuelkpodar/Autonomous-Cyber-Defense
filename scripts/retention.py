"""Apply each tenant's retention periods. Without --apply this is a dry run that deletes nothing.

    python scripts/retention.py                      # what is due, per tenant
    python scripts/retention.py --apply              # delete it
    python scripts/retention.py --tenant demo-a      # one tenant only

A tenant with no periods set keeps everything. Each tenant runs in its own transaction and its
own row-level-security scope; one run removes at most 100,000 rows per kind and says when more
remain. Schedule it (cron, a Kubernetes CronJob) once a day; it is safe to run more often.
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from apps.api.settings import get_settings  # noqa: E402
from packages.core.db import get_engine, rows, tenant_conn  # noqa: E402
from packages.core.retention import remove_files, run_retention  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--apply", action="store_true", help="delete what is due (default: report only)")
    ap.add_argument("--tenant", help="tenant slug; default is every tenant")
    args = ap.parse_args(argv)
    s = get_settings()
    with get_engine(s.database_admin_url).connect() as c:
        tenants = rows(c, "SELECT id, slug FROM tenants WHERE CAST(:s AS text) IS NULL OR slug = :s ORDER BY slug", s=args.tenant)
    if args.tenant and not tenants:
        print(json.dumps({"error": "tenant not found"}))
        return 1
    engine = get_engine(s.database_url)
    ok = True
    for t in tenants:
        tid = str(t["id"])
        try:
            with tenant_conn(engine, tid) as conn:
                report = run_retention(conn, tid, apply=args.apply)
        except Exception as e:  # noqa: BLE001 - one tenant's failure must not stop the others
            report, ok = {"error": type(e).__name__}, False
        else:
            try:
                remove_files(report, s.artifacts_dir, tid)        # only after the deletion has committed
            except Exception as e:  # noqa: BLE001 - what was deleted stays in the report; the file error is added to it
                report, ok = {**report, "file_error": type(e).__name__}, False
        print(json.dumps({"tenant": t["slug"], **report}, sort_keys=True, default=str))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
