"""Backup / restore drill (release-gate T18).

Dumps a database with pg_dump, restores it into a NEW scratch database, and verifies the copy:
identical row counts per table, every tenant's audit hash chain, row-level isolation for the
application role, and that the restored source tables imply exactly the graph Neo4j currently holds
(Neo4j is a projection and is not part of the backup; it is only read here).
The scratch database is dropped afterwards. The source database is only read.

The backup role must be able to read every tenant's rows: tenant tables use FORCE ROW LEVEL
SECURITY, so pg_dump refuses to run as the plain owner role. Use a superuser or a dedicated
role with BYPASSRLS and CREATEDB:

    CREATE ROLE acip_backup LOGIN BYPASSRLS CREATEDB PASSWORD '...';
    GRANT pg_read_all_data TO acip_backup;

    .venv/bin/python scripts/restore_drill.py --backup-url postgresql+psycopg://acip_backup:...@localhost/acip
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy import create_engine, text  # noqa: E402
from sqlalchemy.engine import URL, make_url  # noqa: E402
from sqlalchemy.exc import DBAPIError  # noqa: E402

from packages.core.audit import verify_chain  # noqa: E402
from packages.core.db import rows, scalar, tenant_conn  # noqa: E402
from packages.graph.projection import reconcile  # noqa: E402


class DrillError(RuntimeError):
    pass


def _pg(tool: str, url: URL, *args: str) -> None:
    env = {**os.environ, "PGPASSWORD": url.password or ""}
    cmd = [tool, "-h", url.host or "localhost", "-p", str(url.port or 5432), "-U", url.username or "", *args]
    r = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)  # noqa: S603 - fixed argv, no shell
    if r.returncode != 0:
        raise DrillError(f"{tool} failed: {r.stderr.strip()[:500]}")


def _counts(engine: Any) -> dict[str, int]:
    with engine.connect() as c:
        tables = [r["tablename"] for r in rows(c, "SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY 1")]
        return {t: scalar(c, f'SELECT count(*) FROM "{t}"') for t in tables}  # noqa: S608 - names from pg_tables


def _drop_scratch(src: URL, scratch: str, attempts: int = 30) -> None:
    """Drop the scratch database. Right after a restore the server's autovacuum may be connected to
    it, and a backup role without superuser rights cannot terminate that session, so wait for it."""
    engine = create_engine(src, isolation_level="AUTOCOMMIT")
    try:
        for attempt in range(attempts):
            try:
                with engine.connect() as c:
                    c.execute(text(f'DROP DATABASE IF EXISTS "{scratch}" WITH (FORCE)'))
                return
            except DBAPIError:
                if attempt == attempts - 1:
                    raise
                time.sleep(1)
    finally:
        engine.dispose()


def _restore(dst: URL, scratch: str, dump: str, tmp: str, src_engine: Any, force_sql: bool) -> None:
    """pg_restore directly when client and server share a major version. A newer client writes
    settings an older server rejects (for example ``transaction_timeout`` from version 17), so in
    that case the dump is converted to SQL, those settings are dropped, and psql applies it."""
    client = subprocess.run(["pg_restore", "--version"], capture_output=True, text=True, check=False).stdout  # noqa: S603, S607
    with src_engine.connect() as c:
        server_major = int(scalar(c, "SHOW server_version_num")) // 10000
    if not force_sql and f" {server_major}." in client:
        _pg("pg_restore", dst, "--no-owner", "--exit-on-error", "-d", scratch, dump)
        return
    sql = Path(tmp) / "backup.sql"
    r = subprocess.run(["pg_restore", "--no-owner", "-f", str(sql), dump], capture_output=True, text=True, check=False)  # noqa: S603, S607
    if r.returncode != 0:
        raise DrillError(f"pg_restore failed: {r.stderr.strip()[:500]}")
    kept = [line for line in sql.read_text().splitlines(keepends=True) if not line.startswith("SET transaction_timeout")]
    sql.write_text("".join(kept))
    _pg("psql", dst, "-q", "-v", "ON_ERROR_STOP=1", "-d", scratch, "-f", str(sql))


def run_drill(backup_url: str, app_user: str, app_password: str, keep: bool = False,
              force_sql: bool = False, check_graph: bool = True) -> dict[str, Any]:
    src = make_url(backup_url)
    scratch = f"{src.database}_restore_{uuid.uuid4().hex[:8]}"
    dst = src.set(database=scratch)
    report: dict[str, Any] = {"source": src.database, "restored_into": scratch, "checks": {}}
    src_engine = create_engine(src)
    with src_engine.connect() as c:
        role = c.execute(text("SELECT rolsuper OR rolbypassrls AS reads_all, rolsuper OR rolcreatedb AS creates "
                              "FROM pg_roles WHERE rolname = current_user")).mappings().one()
    if not role["reads_all"] or not role["creates"]:
        raise DrillError("backup role needs BYPASSRLS (or superuser) and CREATEDB; see this script's docstring")
    with tempfile.TemporaryDirectory(prefix="acip-drill-") as tmp:
        dump = str(Path(tmp) / "backup.dump")
        before = _counts(src_engine)
        _pg("pg_dump", src, "-Fc", "-f", dump, src.database or "")
        report["dump_bytes"] = Path(dump).stat().st_size
        with create_engine(src, isolation_level="AUTOCOMMIT").connect() as c:
            c.execute(text(f'CREATE DATABASE "{scratch}"'))
        dst_engine = app_engine = None
        try:
            _restore(dst, scratch, dump, tmp, src_engine, force_sql)
            dst_engine = create_engine(dst)
            after = _counts(dst_engine)
            diff = {t: (before.get(t), after.get(t)) for t in sorted(set(before) | set(after)) if before.get(t) != after.get(t)}
            report["checks"]["row_counts_match"] = not diff
            report["tables"], report["rows"], report["row_count_differences"] = len(after), sum(after.values()), diff

            app_engine = create_engine(dst.set(username=app_user, password=app_password))
            with dst_engine.connect() as c:
                tenants = [str(r["id"]) for r in rows(c, "SELECT id FROM tenants ORDER BY created_at")]
                forced = scalar(c, "SELECT count(*) FROM pg_class WHERE relkind = 'r' AND relforcerowsecurity")
                per_tenant_assets = {str(r["tenant_id"]): r["n"] for r in rows(
                    c, "SELECT tenant_id, count(*) AS n FROM assets GROUP BY tenant_id")}
            report["tenants"], report["tables_with_forced_rls"] = len(tenants), forced
            # The application role, restored with its grants and policies, still sees one tenant at a time.
            with app_engine.connect() as c:
                unscoped = scalar(c, "SELECT count(*) FROM assets")
            isolated, chains_ok, graph_ok, graph_rows = unscoped == 0 and forced > 0, True, True, 0
            for tid in tenants:
                with tenant_conn(app_engine, tid) as c:
                    isolated = isolated and scalar(c, "SELECT count(*) FROM assets") == per_tenant_assets.get(tid, 0) \
                        and scalar(c, "SELECT count(*) FROM assets WHERE tenant_id <> :t", t=tid) == 0
                    chains_ok = chains_ok and verify_chain(c)["ok"]
                    if check_graph:
                        state = reconcile(c, tid)
                        graph_rows += state["source_nodes"] + state["source_edges"]
                        graph_ok = graph_ok and state["consistent"]
            report["checks"].update(tenant_isolation_after_restore=isolated, audit_chains_verify=chains_ok)
            if check_graph:
                report["checks"]["graph_matches_restored_tables"] = graph_ok
                report["graph_rows_compared"] = graph_rows
                # The graph is a projection that follows the tables. With projection work still queued it is
                # expected to be behind, so say so next to a mismatch instead of leaving it unexplained.
                with dst_engine.connect() as c:
                    waiting = c.exec_driver_sql("SELECT count(*) FROM outbox WHERE topic = 'graph.project' AND status <> 'done'").scalar()
                report["projection_messages_not_done"] = waiting
                if waiting and not graph_ok:
                    report["graph_note"] = ("Projection work was still queued when the backup was taken, so the graph is expected to be "
                                            "behind the tables. Let the worker finish and run the drill again; this check stays failed.")
        finally:
            # Close our own connections first: the backup role may not terminate another role's
            # sessions, and a failed DROP here would hide whatever went wrong above.
            for engine in (dst_engine, app_engine):
                if engine is not None:
                    engine.dispose()
            if not keep:
                _drop_scratch(src, scratch)
    src_engine.dispose()
    report["ok"] = all(report["checks"].values()) and len(report["checks"]) == (4 if check_graph else 3)
    return report


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--backup-url", default=os.environ.get("ACIP_BACKUP_DATABASE_URL"), required=not os.environ.get("ACIP_BACKUP_DATABASE_URL"))
    ap.add_argument("--app-user", default="acip_app")
    ap.add_argument("--app-password", default=os.environ.get("ACIP_APP_DB_PASSWORD", "acip_app_dev"))
    ap.add_argument("--keep", action="store_true", help="keep the restored scratch database")
    ap.add_argument("--no-graph", action="store_true", help="skip the comparison with the Neo4j projection")
    a = ap.parse_args()
    out = run_drill(a.backup_url, a.app_user, a.app_password, a.keep, check_graph=not a.no_graph)
    print(json.dumps(out, indent=2, default=str))
    sys.exit(0 if out["ok"] else 1)
