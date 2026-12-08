"""Import an exported sensor file from local disk as normalized events. Nothing is fetched and no
sensor is contacted.

    python scripts/telemetry_import.py --tenant demo-a --format wazuh-alerts --asset-map map.json alerts.json

The asset map is a JSON object from an address, host name or agent name to an asset's external id.
A record with no mapped key is rejected and counted. The file is read in batches; each batch is its
own import job in the tenant's scope. With --dry-run the file is parsed and nothing is stored.
"""
import argparse
import json
import sys
from itertools import batched
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from apps.api.settings import get_settings  # noqa: E402
from packages.connectors import telemetry  # noqa: E402
from packages.connectors.ingest import import_events  # noqa: E402
from packages.core.db import get_engine, one, tenant_conn  # noqa: E402

BATCH_LINES = 5000


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path", type=Path)
    ap.add_argument("--tenant", required=True, help="tenant slug")
    ap.add_argument("--format", required=True, choices=sorted(telemetry.PARSERS))
    ap.add_argument("--asset-map", required=True, type=Path)
    ap.add_argument("--classification", default="imported", choices=["imported", "synthetic"])
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    asset_map = json.loads(args.asset_map.read_text())
    if not isinstance(asset_map, dict) or not all(isinstance(v, str) for v in asset_map.values()):
        print("asset map must be a JSON object of strings", file=sys.stderr)
        return 2
    settings = get_settings()
    with get_engine(settings.database_admin_url).connect() as c:     # only to resolve the slug; data goes through RLS
        tenant = one(c, "SELECT id, slug FROM tenants WHERE slug = :s", s=args.tenant)
    engine = get_engine(settings.database_url)
    if not tenant:
        print("unknown tenant", file=sys.stderr)
        return 2
    total = {"lines": 0, "parsed": 0, "rejected": 0, "skipped_total": 0, "accepted": 0, "duplicates": 0, "quarantined": 0}
    with args.path.open(encoding="utf-8", errors="replace") as fh:
        for n, chunk in enumerate(batched(fh, BATCH_LINES)):
            parsed = telemetry.parse(args.format, "".join(chunk), asset_map, args.classification, max_lines=BATCH_LINES)
            s = parsed.summary()
            for r in s["rejected_sample"]:
                r["line"] += n * BATCH_LINES
            for k in ("lines", "parsed", "rejected", "skipped_total"):
                total[k] += s[k]
            job = None
            if not args.dry_run and parsed.events:
                for ev in parsed.events:
                    ev["tenant_id"] = tenant["slug"]
                    ev["evidence_ref"] = f"{args.format}:line:{int(ev['evidence_ref'].rsplit(':', 1)[1]) + n * BATCH_LINES}"
                with tenant_conn(engine, str(tenant["id"])) as conn:
                    job = import_events(conn, str(tenant["id"]), tenant["slug"], None, parsed.events)
                for k in ("accepted", "duplicates", "quarantined"):
                    total[k] += job[k]
            print(json.dumps({"batch": n, "rejected_sample": s["rejected_sample"], "skipped": s["skipped"],
                              "import_job": job and job["id"]}, default=str))
    print(json.dumps({"file": args.path.name, "format": args.format, "parser_version": telemetry.PARSER_VERSION,
                      "dry_run": args.dry_run, **total}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
