"""Write or check audit anchors: each tenant's latest audit chain hash, kept in a file outside the database.

    python scripts/audit_anchor.py write  --dir /mnt/anchors                 # every tenant whose log moved
    python scripts/audit_anchor.py verify --dir /mnt/anchors                 # every tenant; exit 1 on a problem
    python scripts/audit_anchor.py verify --dir /mnt/anchors --tenant demo-a

The directory defaults to ACIP_AUDIT_ANCHOR_DIR and the key to ACIP_AUDIT_ANCHOR_KEY. ``verify``
exits 1 when an anchor no longer matches the log, the chain is broken or a signature is wrong, and
2 when a tenant has no anchor at all (nothing was checked for it). ``--no-key`` checks without
signatures and says so. See packages/core/anchors.py for what an anchor does not prove.
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from apps.api.settings import get_settings  # noqa: E402
from packages.core.anchors import verify_anchors, write_anchor  # noqa: E402
from packages.core.db import get_engine, rows, tenant_conn  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["write", "verify"])
    ap.add_argument("--dir", help="anchor directory (default: ACIP_AUDIT_ANCHOR_DIR)")
    ap.add_argument("--tenant", help="tenant slug; default is every tenant")
    ap.add_argument("--no-key", action="store_true", help="verify without checking signatures")
    args = ap.parse_args(argv)
    s = get_settings()
    directory = args.dir or s.audit_anchor_dir
    if not directory:
        print(json.dumps({"error": "no anchor directory: pass --dir or set ACIP_AUDIT_ANCHOR_DIR"}))
        return 1
    with get_engine(s.database_admin_url).connect() as c:
        tenants = rows(c, "SELECT id, slug FROM tenants WHERE CAST(:s AS text) IS NULL OR slug = :s ORDER BY slug", s=args.tenant)
    if args.tenant and not tenants:
        print(json.dumps({"error": "tenant not found"}))
        return 1
    engine = get_engine(s.database_url)
    codes: set[int] = set()
    for t in tenants:
        tid = str(t["id"])
        try:
            with tenant_conn(engine, tid) as conn:
                if args.command == "write":
                    report = write_anchor(conn, tid, directory, s.audit_anchor_key)
                    if report.get("reason") == "newer_anchor_exists":
                        codes.add(1)              # the log is shorter than what was anchored: the writer sees it first
                else:
                    report = verify_anchors(conn, tid, directory, None if args.no_key else s.audit_anchor_key)
                    report.pop("note", None)
                    # Without the key the anchors' HMACs were not checked: matching entries alone are not a pass.
                    codes.add(1 if report["ok"] is False else 2 if report["ok"] is None or args.no_key else 0)
        except Exception as e:  # noqa: BLE001 - one tenant's failure must not stop the others
            report = {"error": type(e).__name__}
            codes.add(1)
        print(json.dumps({"tenant": t["slug"], **report}, sort_keys=True, default=str))
    if not tenants:
        print(json.dumps({"error": "no tenant in this database: nothing was " + ("written" if args.command == "write" else "checked")}))
        return 2
    return 1 if 1 in codes else 2 if 2 in codes else 0


if __name__ == "__main__":
    sys.exit(main())
