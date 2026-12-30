"""Export of a tenant's AI records, and the history of those exports (owner decision of 2026-12-29).

A bundle is built like an incident bundle (``cases.write_bundle``): files, a manifest of their hashes and an HMAC over
the manifest, stored as a row of ``exports`` with kind ``ai``. Read-only apart from that row, its file and its audit
entry. Every query is a constant, run on the tenant connection, with named columns and a row limit.

What a bundle is and is not:
* a copy of stored records as they are at the moment of the export, not a log of what agents did. A decision is what was
  asked and answered here; an allow answer is not an action. An event is what a source reported;
* bounded: records with a time are taken from the requested window, and every file holds at most ``ROW_CAP`` rows, the
  newest first. A file that was cut says so (``complete: false``); it is never presented as the whole set;
* metadata only, as the tables are. Free text a person wrote about an agent or a grant (purpose) is left out;
* the HMAC shows the bundle was made by a holder of the platform's export key and not changed since. It is not a
  signature that proves origin to a third party.

The history is the stored rows themselves. A tenant-set retention period removes old exports, AI exports included;
the ``export.create`` audit entry of a removed export stays in the audit log.
"""
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import Connection

from packages.core import cases
from packages.core.db import jdump, rows, scalar

EXPORT_VERSION = "ai-export-1.0"
ROW_CAP = 10_000
MAX_DAYS = 366
HISTORY_LIMIT = 200

# (file, table, columns, time column or None for "all stored rows", order). Constants: nothing here comes from a caller.
_FILES: tuple[tuple[str, str, str, str | None, str], ...] = (
    ("agents.json", "ai_agents", "id, external_id, name, owner, environment, status, approval_state, asset_id, identity_id, model_provider, "
     "model_name, model_version, last_seen_at, data_label, created_at, updated_at, version", None, "created_at DESC, id"),
    ("tools.json", "ai_tools", "id, external_id, tool_version, name, server_ref, manifest_sha256, actions, status, data_label, created_at, "
     "updated_at, version", None, "created_at DESC, id"),
    ("destinations.json", "ai_destinations", "id, external_id, name, kind, status, max_classification, data_label, created_at, updated_at, "
     "version", None, "created_at DESC, id"),
    ("destination_revisions.json", "ai_destination_revisions", "id, destination_id, external_id, status, max_classification, effective_from, "
     "changed_by, created_at", None, "created_at DESC, id"),
    ("delegations.json", "ai_delegations", "id, external_id, agent_id, delegator_ref, delegator_identity_id, parent_id, task_ref, "
     "allowed_actions, allowed_tools, resource_refs, destination_refs, classification_ceiling, starts_at, expires_at, revoked_at, max_depth, "
     "budget_calls, calls_used, data_label, created_at, updated_at, version", None, "created_at DESC, id"),
    ("delegation_revisions.json", "ai_delegation_revisions", "id, seq, delegation_id, external_id, change, state, effective_from, changed_by, "
     "created_at", None, "seq DESC"),
    ("components.json", "ai_components", "id, external_id, comp_version, kind, name, supplier, digest_sha256, license, evaluated_at, depends_on, "
     "used_by_agents, sbom_bom_ref, approval_state, approved_digest, approved_by, approved_at, imported_by, data_label, created_at, updated_at, "
     "version", None, "created_at DESC, id"),
    ("documents.json", "ai_documents", "id, external_id, doc_version, source_ref, trust_label, classification, allowed_agents, content_sha256, "
     "status, revoked_at, data_label, created_at, updated_at, version", None, "created_at DESC, id"),
    ("document_revisions.json", "ai_document_revisions", "id, seq, document_id, external_id, doc_version, change, state, effective_from, "
     "changed_by, created_at", None, "seq DESC"),
    ("memory_revisions.json", "ai_memory_revisions", "id, subject_ref, task_ref, memory_key, revision_no, kind, content_sha256, agent_ref, "
     "run_ref, source_kind, source_refs, status, rollback_of, proposed_by, reviewed_by, reviewed_at, expires_at, data_label, created_at",
     "created_at", "created_at DESC, id"),
    ("framework_link_reviews.json", "ai_framework_link_reviews", "id, seq, rule_id, framework, item, catalog_version, decision, reason, "
     "reviewed_by, reviewed_at", "reviewed_at", "seq DESC"),
    ("decisions.json", "ai_decisions", "id, request_id, request_digest, run_ref, agent_id, agent_ref, tool_ref, tool_version, action, "
     "resource_ref, destination_ref, delegation_ref, task_ref, outcome, reason_codes, facts, obligations, policy_version, mode, decided_at, "
     "expires_at, review_id, alert_id, requested_by, machine_credential_id, request_signature_sha256", "decided_at", "decided_at DESC, id"),
    ("reviews.json", "ai_reviews", "id, decision_id, request_digest, policy_version, status, requested_by, reviewed_by, reviewed_at, comment, "
     "expires_at, consumed_at, created_at", "created_at", "created_at DESC, id"),
    ("containments.json", "ai_containments", "id, action, action_version, agent_id, agent_ref, delegation_ref, tool_ref, alert_id, "
     "incident_id, simulation_id, reason, "
     "lease_minutes, status, proposed_by, decided_by, decided_at, decision_comment, authorization_expires_at, applied_by, applied_at, expires_at, "
     "policy_version, applied_check, released_by, released_at, release_kind, verification, verified_by, verified_at, created_at, version",
     "created_at", "created_at DESC, id"),
    ("local_effects.json", "ai_fixture_effects", "id, decision_id, request_id, kind, summary, observed_at", "observed_at", "observed_at DESC, id"),
    ("runs.json", "ai_runs", "id, external_id, trace_id, agent_id, agent_ref, task_ref, delegation_ref, parent_run_ref, started_at, ended_at, "
     "status, created_at, updated_at, version", "updated_at", "updated_at DESC, id"),
    ("events.json", "ai_events", "id, source_id, event_id, schema_version, event_type, occurred_at, ingested_at, run_ref, trace_id, request_id, "
     "agent_ref, body, content_sha256, collector_id, batch_id", "ingested_at", "ingested_at DESC, id"),
    ("event_batches.json", "ai_event_batches", "id, received_at, credential_id, message_version, body_sha256, sent_at, events, accepted, "
     "duplicates, conflicts, quarantined", "received_at", "received_at DESC, id"),
)
NOT_INCLUDED = (
    "audit entries (the log is checked as a whole with GET /audit/verify, and listed with GET /audit)",
    "free text a person wrote as the purpose of an agent or a delegation, and training provenance text of a component",
    "cloud listings and links, snapshots and what-if runs, retrieval checks, machine credentials and intake settings",
    "alerts and incidents (an incident has its own export)",
)
NOTE = ("AI records as stored when the export was made. A decision is what was asked and answered in this application; an allow answer is not "
        "an action. An event is what a source reported. A row labelled synthetic in data_label is synthetic. Files are bounded: see scope.json.")


def _take(conn: Connection, table: str, columns: str, time_column: str | None, order: str, since: datetime, until: datetime) -> tuple[list, bool]:
    where = f"WHERE {time_column} >= :since AND {time_column} < :until" if time_column else ""
    got = rows(conn, f"SELECT {columns} FROM {table} {where} ORDER BY {order} LIMIT :n",       # noqa: S608 - constants of this module only
               **({"since": since, "until": until} if time_column else {}), n=ROW_CAP + 1)
    return got[:ROW_CAP], len(got) <= ROW_CAP


def export_ai(conn: Connection, tenant_id: str, tenant_slug: str, actor_id: str, artifacts_dir: str, signing_key: str,
              days: int = 30) -> dict[str, Any]:
    if type(days) is not int or not 1 <= days <= MAX_DAYS:
        raise ValueError(f"days must be a whole number from 1 to {MAX_DAYS}")
    until = scalar(conn, "SELECT now()").astimezone(UTC)
    since = until - timedelta(days=days)
    files: dict[str, bytes] = {}
    listed: dict[str, dict[str, Any]] = {}
    for name, table, columns, time_column, order in _FILES:
        got, complete = _take(conn, table, columns, time_column, order, since, until)
        files[name] = jdump(got).encode()
        listed[name] = {"rows": len(got), "complete": complete, "selected_by": f"{time_column} in the window" if time_column else "all stored rows",
                        **({} if complete else {"note": f"cut at the newest {ROW_CAP} rows; older rows of this set are not in the bundle"})}
    scope = {"export_version": EXPORT_VERSION, "window": {"since": since.isoformat(), "until": until.isoformat(), "days": days},
             "row_cap_per_file": ROW_CAP, "complete": all(f["complete"] for f in listed.values()), "files": listed,
             "not_included": list(NOT_INCLUDED)}
    files["scope.json"] = jdump(scope).encode()
    out = cases.write_bundle(conn, tenant_id, tenant_slug, actor_id, files, artifacts_dir, signing_key, kind="ai", note=NOTE,
                             extra={"scope": {k: scope[k] for k in ("export_version", "window", "row_cap_per_file", "complete")},
                                    "rows": {n: f["rows"] for n, f in listed.items()}})
    return {**out, "scope": scope}


def history(conn: Connection) -> dict[str, Any]:
    """Stored AI exports, newest first. ``file_held`` is read from disk now: a row whose file is gone cannot be downloaded."""
    total = scalar(conn, "SELECT count(*) FROM exports WHERE kind = 'ai'")
    got = rows(conn, """SELECT e.id, e.created_at, e.actor_id, u.email AS actor_email, e.path, e.manifest
                        FROM exports e LEFT JOIN users u ON u.id = e.actor_id
                        WHERE e.kind = 'ai' ORDER BY e.created_at DESC, e.id LIMIT :n""", n=HISTORY_LIMIT)
    items = []
    for r in got:
        m = r["manifest"] or {}
        scope = m.get("scope") or {}
        items.append({"id": str(r["id"]), "created_at": r["created_at"], "actor_id": str(r["actor_id"]) if r["actor_id"] else None,
                      "actor_email": r["actor_email"], "window": scope.get("window"), "complete": scope.get("complete"),
                      "export_version": scope.get("export_version"), "rows": m.get("rows") or {},
                      "files": len(m.get("files") or {}), "bytes": sum(f.get("bytes", 0) for f in (m.get("files") or {}).values()),
                      "file_held": bool(r["path"]) and Path(r["path"]).is_file()})
    return {"items": items, "total": total, "shown": len(items), "limit": HISTORY_LIMIT,
            "note": "Exports that are stored now. A retention period set by the tenant removes old exports, these included; the audit "
                    "entry export.create of a removed export stays in the audit log. An export is a copy made at one moment, not a "
                    "record of activity since."}
