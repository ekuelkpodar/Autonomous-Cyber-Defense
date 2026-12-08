"""Export one tenant's records as RDF, or validate them against the shipped SHACL shapes.

    python scripts/rdf_export.py --tenant demo-a                       # Turtle on standard output
    python scripts/rdf_export.py --tenant demo-a --format json-ld -o demo-a.jsonld
    python scripts/rdf_export.py --tenant demo-a --validate             # exit 1 when the data does not conform
    python scripts/rdf_export.py --ontology                             # check the shipped ontology and example files only

Unlike the API this has no size limit; validation of a large tenant can take minutes. Each tenant is
read through its own row-level-security scope. Nothing is written to the database.
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from apps.api.settings import get_settings  # noqa: E402
from packages.core.db import get_engine, one, tenant_conn  # noqa: E402
from packages.semantic import export as sem  # noqa: E402
from packages.semantic import selfcheck  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tenant", help="tenant slug")
    ap.add_argument("--format", choices=sorted(sem.FORMATS), default="turtle")
    ap.add_argument("-o", "--out", type=Path, help="write the export here instead of standard output")
    ap.add_argument("--validate", action="store_true", help="validate instead of exporting")
    ap.add_argument("--ontology", action="store_true", help="check the ontology files, shapes and examples; needs no database")
    args = ap.parse_args(argv)
    if args.ontology:
        report = selfcheck.run()
        print(json.dumps(report, indent=1))
        return 0 if report["ok"] else 1
    if not args.tenant:
        ap.error("--tenant is required unless --ontology is given")
    s = get_settings()
    with get_engine(s.database_admin_url).connect() as c:
        tenant = one(c, "SELECT id, slug, name FROM tenants WHERE slug = :s", s=args.tenant)
    if tenant is None:
        print(json.dumps({"error": "tenant not found"}), file=sys.stderr)
        return 1
    with tenant_conn(get_engine(s.database_url), tenant["id"]) as conn:
        g, stats = sem.build_graph(conn, tenant, max_per_kind=None)
    if args.validate:
        sem.MAX_VALIDATE_TRIPLES = 10**12
        report = sem.validate_graph(g)
        print(json.dumps({**stats, **report}, indent=1))
        return 0 if report["conforms"] else 1
    text = sem.serialize(g, args.format)
    if args.out:
        args.out.write_text(text)
        print(json.dumps({**stats, "file": str(args.out)}), file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
