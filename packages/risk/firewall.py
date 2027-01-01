"""Firewall rule exports compared with an approved export (capability 017).

An operator supplies a rule list for one asset in the neutral format below; it is never fetched and no device is
contacted. Only allow-listed fields of each rule are kept. Another person may approve an export. The view compares
the newest export of each asset with its newest approved one: rules added, removed, changed, and whether the order
of the rules both hold differs. The difference is derived on each read.

Format (``acip-firewall-rules-1``, this platform's own; there is no vendor parser):
``{"format": "acip-firewall-rules-1", "rules": [{"id", "action", "source", "destination", "protocol", "port", "enabled"}]}``

This compares two documents. It says nothing about what the device enforces or what traffic flows, it does not judge
whether a rule is safe, and it never writes a rule anywhere.
"""
import hashlib
import json
from typing import Any

from sqlalchemy.engine import Connection

from packages.core import storable
from packages.core.audit import audit
from packages.core.db import jdump, one, rows

FORMAT = "acip-firewall-rules-1"
PARSER_VERSION = "firewall-rules-1.0"
MAX_RULES = 5_000
ASSET_CAP = 200
SHOWN = 50
FIELDS = ("action", "source", "destination", "protocol", "port", "enabled")
ACTIONS = ("allow", "deny")

CAUTION = ("A comparison of two exported rule lists. It does not show what the device enforces or what traffic flows, and no rule is "
           "judged safe or unsafe. Nothing is written to any device.")


class FirewallError(Exception):
    def __init__(self, code: str, message: str, status: int = 422):
        self.code, self.message, self.status = code, message, status


def parse(content: str) -> tuple[str, list[dict[str, Any]]]:
    """(sha256 of the text, rules in file order). Refuses the whole file on the first rule that cannot be read."""
    digest = hashlib.sha256(content.encode("utf-8", "surrogatepass")).hexdigest()
    try:
        doc = json.loads(content)
    except (ValueError, RecursionError):
        raise FirewallError("invalid_document", "The file is not JSON.") from None
    if not isinstance(doc, dict) or doc.get("format") != FORMAT or not isinstance(doc.get("rules"), list):
        raise FirewallError("invalid_document", f"Not a rule list in the format {FORMAT}.")
    if len(doc["rules"]) > MAX_RULES:
        raise FirewallError("too_many_rules", f"More than {MAX_RULES} rules; the file is refused, not cut.")
    out, seen = [], set()
    for n, r in enumerate(doc["rules"], 1):
        if not isinstance(r, dict):
            raise FirewallError("invalid_rule", f"Rule {n} is not an object.")
        rule: dict[str, Any] = {}
        for f in ("id", "source", "destination", "protocol", "port"):
            v = r.get(f)
            if not isinstance(v, str) or not 1 <= len(v) <= 200 or storable.problem(v):
                raise FirewallError("invalid_rule", f"Rule {n} has no usable '{f}' (text of 1 to 200 characters).")
            rule[f] = v
        if r.get("action") not in ACTIONS:
            raise FirewallError("invalid_rule", f"Rule {n}: action must be one of {', '.join(ACTIONS)}.")
        if not isinstance(r.get("enabled", True), bool):
            raise FirewallError("invalid_rule", f"Rule {n}: enabled must be true or false.")
        rule["action"], rule["enabled"] = r["action"], r.get("enabled", True)
        if rule["id"] in seen:
            raise FirewallError("invalid_rule", f"Rule {n} repeats the id of an earlier rule.")
        seen.add(rule["id"])
        out.append(rule)
    return digest, out


def compare(approved: list[dict[str, Any]], now: list[dict[str, Any]]) -> dict[str, Any]:
    was, cur = {r["id"]: r for r in approved}, {r["id"]: r for r in now}
    added = [i for i in cur if i not in was]
    removed = [i for i in was if i not in cur]
    changed = [{"id": i, "fields": [f for f in FIELDS if cur[i][f] != was[i][f]]} for i in cur if i in was and cur[i] != was[i]]
    order = [i for i in was if i in cur] != [i for i in cur if i in was]
    return {"added": [cur[i] for i in added[:SHOWN]], "removed": [was[i] for i in removed[:SHOWN]], "changed": changed[:SHOWN],
            "order_of_shared_rules_differs": order, "shown_per_list": SHOWN,
            "counts": {"added": len(added), "removed": len(removed), "changed": len(changed)}}


def store(conn: Connection, tenant_id: str, actor_id: str, asset_id: str, content: str, request_id: str | None) -> dict[str, Any]:
    digest, rules = parse(content)
    row = one(conn, """INSERT INTO firewall_exports (tenant_id, asset_id, file_sha256, rules, rule_count, parser_version, imported_by)
                       VALUES (:t, CAST(:a AS uuid), :d, CAST(:r AS jsonb), :n, :v, :by)
                       RETURNING id::text AS id, asset_id::text AS asset_id, file_sha256, rule_count, created_at""",
              t=tenant_id, a=asset_id, d=digest, r=jdump(rules), n=len(rules), v=PARSER_VERSION, by=actor_id) or {}
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="firewall.export.imported", object_type="firewall_export", object_id=row["id"],
          correlation_id=request_id)
    return {**row, "parser_version": PARSER_VERSION, "approved": False, "kept": "rule id, action, source, destination, protocol, port, enabled"}


def approve(conn: Connection, tenant_id: str, actor_id: str, export_id: str, request_id: str | None) -> dict[str, Any]:
    e = one(conn, "SELECT imported_by::text AS imported_by FROM firewall_exports WHERE id = CAST(:i AS uuid)", i=export_id)
    if e is None:
        raise FirewallError("not_found", "Export not found.", 404)
    if e["imported_by"] == actor_id:
        raise FirewallError("self_review", "The person who imported an export cannot approve it.", 403)
    if one(conn, "SELECT 1 AS x FROM firewall_approvals WHERE export_id = CAST(:i AS uuid)", i=export_id):
        raise FirewallError("already_approved", "This export is already approved.", 409)
    row = one(conn, """INSERT INTO firewall_approvals (tenant_id, export_id, approved_by) VALUES (:t, CAST(:i AS uuid), :by)
                       RETURNING id::text AS id, export_id::text AS export_id, created_at""", t=tenant_id, i=export_id, by=actor_id) or {}
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="firewall.export.approved", object_type="firewall_export", object_id=export_id,
          correlation_id=request_id)
    return {**row, "effect": "recorded only: nothing was sent to any device"}


_ASSETS = """SELECT a.id::text AS id, a.external_id, a.name FROM assets a
             WHERE EXISTS (SELECT 1 FROM firewall_exports e WHERE e.asset_id = a.id) ORDER BY a.external_id LIMIT :n"""
_NEWEST = """SELECT id::text AS id, rules, rule_count, file_sha256, created_at, imported_by::text AS imported_by FROM firewall_exports
             WHERE asset_id = CAST(:a AS uuid) ORDER BY created_at DESC, id LIMIT 1"""
_APPROVED = """SELECT e.id::text AS id, e.rules, e.rule_count, e.file_sha256, e.created_at, p.created_at AS approved_at,
                      p.approved_by::text AS approved_by
               FROM firewall_approvals p JOIN firewall_exports e ON e.id = p.export_id
               WHERE e.asset_id = CAST(:a AS uuid) ORDER BY p.created_at DESC, p.id LIMIT 1"""


def overview(conn: Connection) -> dict[str, Any]:
    base = {"parser_version": PARSER_VERSION, "format": FORMAT, "caution": CAUTION, "read_limits": {"assets": ASSET_CAP}}
    assets = rows(conn, _ASSETS, n=ASSET_CAP + 1)
    if len(assets) > ASSET_CAP:
        return {**base, "complete": None, "items": [], "reason": f"More than {ASSET_CAP} assets with rule exports; nothing is judged on a part."}
    items = []
    for a in assets:
        new, ok = one(conn, _NEWEST, a=a["id"]) or {}, one(conn, _APPROVED, a=a["id"])
        brief = lambda e: {"id": e["id"], "imported_at": e["created_at"], "rules": e["rule_count"], "file_sha256": e["file_sha256"]}  # noqa: E731
        item: dict[str, Any] = {"asset": a, "newest_export": {**brief(new), "imported_by": new["imported_by"]}, "approved_export": None,
                                "differences": None}
        if ok is None:
            item["state"] = "no_approved_export"
        else:
            item["approved_export"] = {**brief(ok), "approved_at": ok["approved_at"], "approved_by": ok["approved_by"]}
            if ok["id"] == new["id"]:
                item["state"] = "newest_export_is_the_approved_one"
            else:
                d = compare(ok["rules"], new["rules"])
                item["differences"] = d
                differs = any(d["counts"].values()) or d["order_of_shared_rules_differs"]
                item["state"] = "differs_from_approved" if differs else "same_rules_as_approved"
        items.append(item)
    states = ("differs_from_approved", "no_approved_export", "same_rules_as_approved", "newest_export_is_the_approved_one")
    items.sort(key=lambda i: (states.index(i["state"]), i["asset"]["external_id"]))
    return {**base, "complete": True, "items": items,
            "totals": {"assets": len(items), **{s: sum(1 for i in items if i["state"] == s) for s in states}}}
