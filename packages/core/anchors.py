"""Audit chain anchors: the latest chain hash of a tenant, written to a file outside the database.

The hash chain in ``audit_log`` shows a change to one entry, but someone who can rewrite the table
can recompute every hash after it, or cut entries off the end, and the chain still verifies. An
anchor is a record of "at this time, entry number N had this hash", kept where the database cannot
reach it. If the table is later rewritten or shortened, the anchors no longer match.

What this does and does not give:

* The record is authenticated with HMAC-SHA256 under a shared key. That is not a public-key
  signature: whoever holds the key and can write the file can make a new, valid-looking file.
* It is only as far "outside" as the directory is. On the same disk as the database it stops
  someone who has database access only. Mount storage the database host cannot rewrite (a
  write-once bucket, another machine) to get more.
* Entries written after the latest anchor are not covered. Removing lines from the end of the
  anchor file cannot be seen from the file alone.
* Writing an anchor does not check the chain. ``verify`` does both.

Nothing here writes to the database, and nothing in a request path writes an anchor.
"""
from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID

from sqlalchemy import Connection, Engine

from packages.core.audit import GENESIS, flush, verify_chain
from packages.core.db import jdump, one, rows, tenant_conn
from packages.core.hashing import sha256_bytes

ANCHOR_VERSION = "audit-anchor-1.0"
BODY_FIELDS = ("v", "tenant_id", "seq", "entries", "entry_hash", "anchored_at", "prev")
NOTE = ("An anchor shows that the audit log still contains what it contained when the anchor was written. "
        "It is authenticated with a shared key, not a public-key signature, and entries after the latest anchor are not covered.")


def anchor_path(directory: str | Path, tenant_id: str | UUID) -> Path:
    return Path(directory) / f"{UUID(str(tenant_id))}.anchors.jsonl"       # UUID() keeps anything else out of the path


def _sign(body: dict[str, Any], key: str) -> str:
    return hmac.new(key.encode(), jdump({k: body[k] for k in BODY_FIELDS}).encode(), hashlib.sha256).hexdigest()


def chain_head(conn: Connection) -> dict[str, Any] | None:
    """Latest entry of the current tenant's chain and how many entries lead up to it, in one snapshot."""
    flush(conn)
    return one(conn, """SELECT a.seq, a.entry_hash, (SELECT count(*) FROM audit_log b WHERE b.seq <= a.seq) AS entries
                        FROM audit_log a ORDER BY a.seq DESC LIMIT 1""")


def _lines(path: Path) -> list[str]:
    return [ln for ln in path.read_text().splitlines() if ln.strip()] if path.exists() else []


def write_anchor(conn: Connection, tenant_id: str, directory: str | Path, key: str) -> dict[str, Any]:
    """Append one anchor for the tenant's current chain head. Writes nothing when the log is empty or
    the head is the one already anchored."""
    if chain_head(conn) is None:
        return {"written": False, "reason": "empty_log"}
    path = anchor_path(directory, tenant_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)                                     # two workers must not interleave lines
        fh.seek(0)
        existing = [ln for ln in fh.read().splitlines() if ln.strip()]
        # Read the head only now, under the file lock: a writer that read it earlier could append an older head after
        # a newer one, and the file would report "out of order" for good.
        head = chain_head(conn)
        assert head is not None
        prev = GENESIS
        if existing:
            prev = sha256_bytes(existing[-1].encode())
            try:
                last = json.loads(existing[-1])
            except ValueError:
                last = {}
            if last.get("seq") == head["seq"] and last.get("entry_hash") == head["entry_hash"]:
                return {"written": False, "reason": "unchanged", "seq": head["seq"]}
            if isinstance(last.get("seq"), int) and last["seq"] > head["seq"]:
                return {"written": False, "reason": "newer_anchor_exists", "seq": head["seq"]}
        body = {"v": ANCHOR_VERSION, "tenant_id": str(tenant_id), "seq": head["seq"], "entries": head["entries"],
                "entry_hash": head["entry_hash"], "anchored_at": datetime.now(UTC).isoformat(timespec="seconds"), "prev": prev}
        fh.write(jdump({**body, "sig": _sign(body, key)}) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    return {"written": True, "seq": head["seq"], "entries": head["entries"], "file": path.name}


_AT_ANCHORS = """SELECT seq, entry_hash, n FROM (SELECT seq, entry_hash, row_number() OVER (ORDER BY seq) AS n FROM audit_log) x
                 WHERE seq = ANY(:seqs)"""        # the database numbers the entries; only the anchored ones are returned


def verify_anchors(conn: Connection, tenant_id: str, directory: str | Path, key: str | None,
                   chain_limit: int | None = None) -> dict[str, Any]:
    """Compare every anchor in the tenant's file with the audit log as it is now, and verify the chain.

    ``ok`` is True only when at least one anchor exists and nothing is wrong. With no anchor file the
    result says so (``anchors: 0``, ``ok: None``): absence of an anchor is not a pass. Without a key
    the signatures are not checked and the result says that too. With ``chain_limit`` the chain is
    rehashed for at most that many entries; if the log is longer and nothing is wrong, ``ok`` is None
    (the anchors match, the chain was not checked to the end): not a pass.
    """
    flush(conn)
    lines = _lines(anchor_path(directory, tenant_id))
    chain = verify_chain(conn, limit=chain_limit)
    out: dict[str, Any] = {"anchors": len(lines), "ok": None, "problems": [], "signatures_checked": key is not None,
                           "chain": chain, "latest": None, "entries_after_latest": None, "note": NOTE}
    if not lines:
        return out
    wanted = set()
    for line in lines:
        try:
            seq = json.loads(line).get("seq")
        except (ValueError, AttributeError):
            continue
        if type(seq) is int and -2**63 <= seq < 2**63:
            wanted.add(seq)
    log: dict[int, tuple[str, int]] = {r["seq"]: (r["entry_hash"], r["n"]) for r in rows(conn, _AT_ANCHORS, seqs=sorted(wanted))} if wanted else {}
    problems: list[dict[str, Any]] = []
    prev, last_seq, latest = GENESIS, 0, None
    for i, line in enumerate(lines, start=1):
        def bad(problem: str, i: int = i, **extra: Any) -> None:
            problems.append({"line": i, "problem": problem, **extra})
        try:
            a = json.loads(line)
            if not isinstance(a, dict) or any(f not in a for f in (*BODY_FIELDS, "sig")):
                raise ValueError
        except ValueError:
            bad("unreadable")
            prev = sha256_bytes(line.encode())
            continue
        if key is not None and not hmac.compare_digest(str(a["sig"]).encode(), _sign(a, key).encode()):
            bad("signature_invalid")
        if a["prev"] != prev:
            bad("anchor_file_edited")                                      # a line before this one was removed or changed
        prev = sha256_bytes(line.encode())
        if a["tenant_id"] != str(tenant_id):
            bad("other_tenant")
            continue
        if not isinstance(a["seq"], int) or a["seq"] < last_seq:
            bad("out_of_order")
        else:
            last_seq = a["seq"]
        found = log.get(a["seq"]) if type(a["seq"]) is int else None            # a sequence that is not a number is never looked up
        if found is None:
            bad("entry_missing", seq=a["seq"])                             # the log was cut short or the entry removed
        elif found[0] != a["entry_hash"]:
            bad("entry_changed", seq=a["seq"])                             # the log was rewritten
        elif found[1] != a["entries"]:
            bad("entries_before_differ", seq=a["seq"], anchored=a["entries"], now=found[1])
        latest = {"seq": a["seq"], "entries": a["entries"], "anchored_at": a["anchored_at"]}
    if chain["ok"] is False:
        problems.append({"line": None, "problem": "chain_broken", "seq": chain["broken_at_seq"]})
    # A problem is a problem whatever was left unchecked; without one, a chain not checked to the end is not a pass.
    out.update(problems=problems, ok=False if problems else True if chain["ok"] else None, latest=latest)
    if latest is not None and type(latest["seq"]) is int and latest["seq"] in wanted:
        out["entries_after_latest"] = one(conn, "SELECT count(*) AS n FROM audit_log WHERE seq > :s", s=latest["seq"])["n"]
    return out


def anchor_all(engine: Engine, directory: str | Path, key: str) -> dict[str, int]:
    """One anchor per tenant whose chain head moved. Each tenant is read in its own scope; a failure
    for one tenant does not stop the others and is counted, never hidden."""
    with engine.begin() as conn:
        tenants = [str(r["tenant_id"]) for r in rows(conn, "SELECT audit_anchor_tenants() AS tenant_id")]
    counts = {"tenants": len(tenants), "written": 0, "unchanged": 0, "empty": 0, "failed": 0}
    for tenant_id in tenants:
        try:
            with tenant_conn(engine, tenant_id) as conn:
                r = write_anchor(conn, tenant_id, directory, key)
        except Exception:  # noqa: BLE001
            counts["failed"] += 1
            continue
        counts["written" if r["written"] else "empty" if r["reason"] == "empty_log" else "unchanged"] += 1
    return counts
