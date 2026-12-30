"""Read-only check: no row of one tenant references a row of another tenant through a foreign key.

PostgreSQL checks a foreign key without row-level security, so a foreign key alone never stops a row of one tenant from
naming a row of another: the application looks every such id up on the tenant connection first. This script looks for rows
where that did not happen (one such defect, in plan creation, was fixed on 2026-12-30). It reads every single-column
foreign key between two tables that both hold a tenant id, counts the rows whose two tenants differ, and reports them.
It changes nothing and repairs nothing: what to do with a reported row is a person's decision.

It must read every tenant's rows, so it needs a superuser or a role with BYPASSRLS, the same as the restore drill:

    .venv/bin/python scripts/check_tenant_references.py --backup-url postgresql+psycopg://acip_backup:...@localhost/acip

Exit code 0: nothing found. 1: at least one row found. 2: the check could not run.
"""
import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy import create_engine, text  # noqa: E402

SAMPLE = 5          # tenant pairs named per finding

# Single-column foreign keys in the public schema whose two tables both have a tenant_id column.
FOREIGN_KEYS = """
SELECT c.conname AS name, child.relname AS child, ca.attname AS child_column, parent.relname AS parent, pa.attname AS parent_column
FROM pg_constraint c
JOIN pg_class child ON child.oid = c.conrelid JOIN pg_namespace n ON n.oid = child.relnamespace AND n.nspname = 'public'
JOIN pg_class parent ON parent.oid = c.confrelid
JOIN pg_attribute ca ON ca.attrelid = c.conrelid AND ca.attnum = c.conkey[1]
JOIN pg_attribute pa ON pa.attrelid = c.confrelid AND pa.attnum = c.confkey[1]
WHERE c.contype = 'f' AND array_length(c.conkey, 1) = 1
  AND EXISTS (SELECT 1 FROM pg_attribute t WHERE t.attrelid = c.conrelid AND t.attname = 'tenant_id' AND NOT t.attisdropped)
  AND EXISTS (SELECT 1 FROM pg_attribute t WHERE t.attrelid = c.confrelid AND t.attname = 'tenant_id' AND NOT t.attisdropped)
ORDER BY child.relname, ca.attname"""
# Foreign keys of more than one column between such tables are counted and named, not checked.
WIDER = FOREIGN_KEYS.replace("array_length(c.conkey, 1) = 1", "array_length(c.conkey, 1) > 1")


class CheckError(Exception):
    pass


def check(url: str) -> dict[str, Any]:
    engine = create_engine(url)
    try:
        with engine.connect() as c:
            c.execute(text("SET TRANSACTION READ ONLY"))
            if not c.execute(text("SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user")).scalar():
                raise CheckError("This role is under row-level security and would see no tenant's rows: the check would pass without "
                                 "having looked. Use a superuser or a role with BYPASSRLS.")
            keys = [dict(r._mapping) for r in c.execute(text(FOREIGN_KEYS))]
            findings = []
            for k in keys:
                # Identifiers come from the catalog of this database, not from a caller.
                join = (f'FROM "{k["child"]}" c JOIN "{k["parent"]}" p ON c."{k["child_column"]}" = p."{k["parent_column"]}" '
                        "WHERE c.tenant_id <> p.tenant_id")
                n = c.execute(text(f"SELECT count(*) {join}")).scalar()  # noqa: S608
                if n:
                    pairs = c.execute(text(f"SELECT DISTINCT c.tenant_id AS row_tenant, p.tenant_id AS referenced_tenant {join} "  # noqa: S608
                                           f"ORDER BY 1, 2 LIMIT {SAMPLE}"))
                    findings.append({"table": k["child"], "column": k["child_column"], "references": f'{k["parent"]}.{k["parent_column"]}',
                                     "rows": n, "tenant_pairs": [{"row_tenant": str(r.row_tenant), "referenced_tenant": str(r.referenced_tenant)}
                                                                 for r in pairs]})
            wider = [f'{r._mapping["child"]}.{r._mapping["name"]}' for r in c.execute(text(WIDER))]
    finally:
        engine.dispose()
    return {"foreign_keys_checked": len(keys), "findings": findings, "ok": not findings,
            "not_checked": {"foreign_keys_of_more_than_one_column": wider,
                            "ids_kept_outside_a_foreign_key": "ids inside JSON columns, such as the ids a plan was asked for, are not looked at"},
            "changed": "nothing: the check only reads"}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--backup-url", default=os.environ.get("ACIP_BACKUP_DATABASE_URL"), required=not os.environ.get("ACIP_BACKUP_DATABASE_URL"))
    a = ap.parse_args()
    try:
        out = check(a.backup_url)
    except CheckError as e:
        print(json.dumps({"ok": None, "error": str(e)}, indent=2))
        sys.exit(2)
    print(json.dumps(out, indent=2))
    sys.exit(0 if out["ok"] else 1)
