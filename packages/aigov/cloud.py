"""Cloud resource identifiers from export files an operator supplies. No cloud API is called and nothing is fetched.

Three readers, each for one documented listing format:

- ``aws-tagging``: the output of the Resource Groups Tagging API's get-resources (``ResourceTagMappingList``).
  That API does not return resources that were never tagged, so this list is partial by construction.
- ``azure-resources``: resource entries with ``id``, ``type`` and ``location``, as the Resources list operation
  describes them, either as a bare list or wrapped in ``value``. The provider's page shows no sample of the
  command-line output, so the bare-list shape is accepted, not confirmed.
- ``gcp-assets``: Cloud Asset Inventory ``Asset`` objects (``name``, ``assetType``, ``ancestors``), as a list or
  as newline-delimited JSON text. Field names are the camelCase names of the published schema.

Field names were read from the providers' documentation on the date in ``NAMES_READ``. From each entry only the
identifier, the account it names, its type, its region and the value of the one tag the operator names as the
owner tag are kept. No other tag, label, property, policy or configuration is read. Every entry is accounted
for: recorded, rejected with a reason, or skipped as a repeat.

An inventory is not coverage and not protection: it says which identifiers a file listed on the day the operator
says it was taken. A resource missing from a later export is not deleted and is not claimed to be gone.
"""
import hashlib
import json
import re
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import Connection

from packages.core.audit import audit
from packages.core.db import execute_many, jdump, one, rows

READER_VERSION = "cloud-export-reader-1.0"
NAMES_READ = "2026-12-20"
MAX_ENTRIES = 20000
BATCH = 1000
FORMATS = {"aws-tagging": "aws", "azure-resources": "azure", "gcp-assets": "gcp"}
AWS_PARTITIONS = ("aws", "aws-cn", "aws-us-gov")
# A rule with a name, so a match can be explained: the type starts with one of these. The list is the maintainers'
# and was not read from the providers' documentation; it is incomplete, and a match says nothing about how a
# resource is used.
AI_TYPE_RULE = "type_prefix_on_maintainers_list"
AI_TYPE_PREFIXES = {"aws": ("bedrock", "sagemaker"),
                    "azure": ("microsoft.machinelearningservices/", "microsoft.cognitiveservices/"),
                    "gcp": ("aiplatform.googleapis.com/",)}
GAPS = {"aws": "The tagging list does not return resources that were never tagged, so this is a partial list of the account.",
        "azure": "Only what the listing identity could see in the listed subscriptions is in the file.",
        "gcp": "Only the asset types and the scope the export was run for are in the file. Labels are not read, so no owner is taken."}
_AZURE_ID = re.compile(r"^/subscriptions/([^/]{1,100})(?:/resourceGroups/[^/]+)?/providers/.+", re.IGNORECASE)
_GCP_PLACE = re.compile(r"/(?:locations|regions|zones)/([^/]+)")
_GCP_PROJECT = re.compile(r"/projects/([^/]+)")


class CloudExportError(ValueError):
    """The document as a whole is not in the stated format."""


def _text(v: Any, what: str, limit: int) -> str:
    if not isinstance(v, str) or not v.strip():
        raise ValueError(f"{what} is missing")
    v = v.strip()
    if len(v) > limit:
        raise ValueError(f"{what} is longer than {limit} characters")
    return v


def _owner(value: Any) -> str | None:
    return value.strip()[:200] if isinstance(value, str) and value.strip() else None


def _aws(raw: dict[str, Any], owner_tag: str | None) -> dict[str, Any]:
    arn = _text(raw.get("ResourceARN"), "ResourceARN", 2048)
    parts = arn.split(":", 5)
    if len(parts) != 6 or parts[0] != "arn" or parts[1] not in AWS_PARTITIONS or not parts[2] or not parts[5]:
        raise ValueError("ResourceARN is not in the form arn:partition:service:region:account-id:resource")
    kind = re.split(r"[/:]", parts[5], maxsplit=1)
    tags = raw.get("Tags") or []
    if not isinstance(tags, list):
        raise ValueError("Tags must be a list")
    owner = next((t.get("Value") for t in tags if isinstance(t, dict) and owner_tag and t.get("Key") == owner_tag), None)
    return {"resource_id": arn, "account_ref": parts[4], "resource_type": (f"{parts[2]}:{kind[0]}" if len(kind) == 2 else parts[2])[:300],
            "region": parts[3] or None, "owner": _owner(owner)}


def _azure(raw: dict[str, Any], owner_tag: str | None) -> dict[str, Any]:
    rid = _text(raw.get("id"), "id", 2048)
    m = _AZURE_ID.match(rid)
    if not m:
        raise ValueError("id is not in the form /subscriptions/{id}/.../providers/...")
    tags = raw.get("tags") or {}
    if not isinstance(tags, dict):
        raise ValueError("tags must be an object")
    location = raw.get("location")
    return {"resource_id": rid, "account_ref": m.group(1), "resource_type": _text(raw.get("type"), "type", 300),
            "region": location.strip()[:100] if isinstance(location, str) and location.strip() else None,
            "owner": _owner(tags.get(owner_tag)) if owner_tag else None}


def _gcp(raw: dict[str, Any], owner_tag: str | None) -> dict[str, Any]:
    name = _text(raw.get("name"), "name", 2048)
    if not name.startswith("//"):
        raise ValueError("name is not a full resource name (it must start with //)")
    ancestors = raw.get("ancestors") or []
    if not isinstance(ancestors, list):
        raise ValueError("ancestors must be a list")
    project = next((a for a in ancestors if isinstance(a, str) and a.startswith("projects/")), None)
    in_name = _GCP_PROJECT.search(name)
    account = project or (f"projects/{in_name.group(1)}" if in_name else next((a for a in ancestors if isinstance(a, str)), ""))
    place = _GCP_PLACE.search(name)
    return {"resource_id": name, "account_ref": account[:200], "resource_type": _text(raw.get("assetType"), "assetType", 300),
            "region": place.group(1)[:100] if place else None, "owner": None}


_READERS = {"aws-tagging": _aws, "azure-resources": _azure, "gcp-assets": _gcp}


def _entries(fmt: str, document: Any) -> list[Any]:
    if fmt == "aws-tagging":
        entries = document.get("ResourceTagMappingList") if isinstance(document, dict) else None
        if not isinstance(entries, list):
            raise CloudExportError("not a tagging list: 'ResourceTagMappingList' must be a list")
        if document.get("PaginationToken"):
            raise CloudExportError("the file carries a PaginationToken, so it is one page of a longer list; supply the whole list")
    elif fmt == "azure-resources":
        entries = document.get("value") if isinstance(document, dict) else document
        if not isinstance(entries, list):
            raise CloudExportError("not a resource list: expected a list of resources, or an object with 'value'")
        if isinstance(document, dict) and document.get("nextLink"):
            raise CloudExportError("the file carries a nextLink, so it is one page of a longer list; supply the whole list")
    else:
        if isinstance(document, str):
            entries = []
            for n, line in enumerate(document.splitlines(), 1):
                if line.strip():
                    try:
                        entries.append(json.loads(line))
                    except ValueError:
                        raise CloudExportError(f"line {n} is not JSON") from None
        else:
            entries = document
        if not isinstance(entries, list):
            raise CloudExportError("not an asset list: expected a list of assets or newline-delimited JSON text")
    if len(entries) > MAX_ENTRIES:
        raise CloudExportError(f"more than {MAX_ENTRIES} entries; split the export by account")
    return entries


def read(fmt: str, document: Any, owner_tag: str | None = None) -> dict[str, Any]:
    """Pure. Returns the resources read, the entries rejected with a reason, and how many repeats were skipped."""
    if fmt not in FORMATS:
        raise CloudExportError(f"unknown format; supported: {', '.join(sorted(FORMATS))}")
    entries = _entries(fmt, document)
    provider = FORMATS[fmt]
    seen: set[str] = set()
    resources: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    skipped = 0
    for n, raw in enumerate(entries):
        try:
            if not isinstance(raw, dict):
                raise ValueError("entry is not an object")
            r = _READERS[fmt](raw, owner_tag)
        except ValueError as e:
            if len(rejected) < 100:                     # the count below covers the rest
                rejected.append({"entry": n, "reason": str(e)})
            continue
        if r["resource_id"] in seen:
            skipped += 1
            continue
        seen.add(r["resource_id"])
        resources.append({**r, "provider": provider})
    rejected_count = len(entries) - len(resources) - skipped
    return {"reader_version": READER_VERSION, "format": fmt, "provider": provider, "entries": len(entries),
            "resources": resources, "rejected": rejected, "rejected_count": rejected_count, "skipped_repeats": skipped,
            "fields_not_read": ["every tag or label except the named owner tag", "properties", "configuration", "policies", "relationships"],
            "gap": GAPS[provider]}


def import_export(conn: Connection, tenant_id: str, actor_id: str | None, *, fmt: str, document: Any, exported_at: datetime,
                  data_label: str, owner_tag: str | None) -> dict[str, Any]:
    if exported_at > datetime.now(UTC):
        raise CloudExportError("exported_at is in the future")
    out = read(fmt, document, owner_tag)
    resources = out.pop("resources")
    if not resources:
        raise CloudExportError("the file lists no resource that can be recorded")
    digest = hashlib.sha256((document if isinstance(document, str) else jdump(document)).encode()).hexdigest()
    accounts = sorted({r["account_ref"] for r in resources})
    imp = one(conn, """INSERT INTO ai_cloud_imports (tenant_id, provider, format, reader_version, file_sha256, exported_at, data_label,
                         owner_tag, recorded, rejected, skipped, accounts, imported_by)
                       VALUES (:t, :p, :f, :rv, :h, :at, :dl, :ot, :n, :rej, :sk, CAST(:acc AS jsonb), CAST(:u AS uuid))
                       RETURNING id, seq""",
              t=tenant_id, p=out["provider"], f=fmt, rv=READER_VERSION, h=digest, at=exported_at, dl=data_label, ot=owner_tag,
              n=len(resources), rej=out["rejected_count"], sk=out["skipped_repeats"], acc=jdump(accounts[:500]), u=actor_id) or {}
    params = [{**r, "t": tenant_id, "h": hashlib.sha256(r["resource_id"].encode()).hexdigest(), "dl": data_label, "i": imp["id"],
               "at": exported_at} for r in resources]
    # An older export imported later never moves a resource's newest sighting backwards, and never replaces what a newer one said.
    sql = """INSERT INTO ai_cloud_resources (tenant_id, provider, account_ref, resource_id, resource_id_sha256, resource_type, region,
                 owner, data_label, first_import_id, last_import_id, first_exported_at, last_exported_at)
             VALUES (:t, :provider, :account_ref, :resource_id, :h, :resource_type, :region, :owner, :dl, :i, :i, :at, :at)
             ON CONFLICT (tenant_id, provider, resource_id_sha256) DO UPDATE SET
               first_exported_at = LEAST(ai_cloud_resources.first_exported_at, EXCLUDED.first_exported_at),
               first_import_id = CASE WHEN EXCLUDED.first_exported_at < ai_cloud_resources.first_exported_at
                                      THEN EXCLUDED.first_import_id ELSE ai_cloud_resources.first_import_id END,
               resource_type = CASE WHEN EXCLUDED.last_exported_at >= ai_cloud_resources.last_exported_at
                                    THEN EXCLUDED.resource_type ELSE ai_cloud_resources.resource_type END,
               region = CASE WHEN EXCLUDED.last_exported_at >= ai_cloud_resources.last_exported_at
                             THEN EXCLUDED.region ELSE ai_cloud_resources.region END,
               owner = CASE WHEN EXCLUDED.last_exported_at >= ai_cloud_resources.last_exported_at
                            THEN EXCLUDED.owner ELSE ai_cloud_resources.owner END,
               data_label = CASE WHEN EXCLUDED.last_exported_at >= ai_cloud_resources.last_exported_at
                                 THEN EXCLUDED.data_label ELSE ai_cloud_resources.data_label END,
               last_import_id = CASE WHEN EXCLUDED.last_exported_at >= ai_cloud_resources.last_exported_at
                                     THEN EXCLUDED.last_import_id ELSE ai_cloud_resources.last_import_id END,
               last_exported_at = GREATEST(ai_cloud_resources.last_exported_at, EXCLUDED.last_exported_at),
               updated_at = now(), version = ai_cloud_resources.version + 1"""
    for start in range(0, len(params), BATCH):
        execute_many(conn, sql, params[start:start + BATCH])
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="ai.cloud.import", object_type="ai_cloud_import", object_id=str(imp["id"]),
          after={"provider": out["provider"], "format": fmt, "recorded": len(resources), "rejected": out["rejected_count"],
                 "file_sha256": digest})
    return {"import_id": str(imp["id"]), "file_sha256": digest, "recorded": len(resources), "accounts": accounts[:500],
            "exported_at": exported_at, "data_label": data_label, "owner_tag": owner_tag, **out}


def _ai_match_sql() -> str:
    """Constant SQL for the named type rule, built from the constants above only."""
    parts = []
    for provider, prefixes in sorted(AI_TYPE_PREFIXES.items()):
        likes = " OR ".join(f"lower(resource_type) LIKE '{p}%'" for p in prefixes)
        parts.append(f"(provider = '{provider}' AND ({likes}))")
    return "(" + " OR ".join(parts) + ")"


AI_MATCH = _ai_match_sql()


def view(conn: Connection) -> dict[str, Any]:
    """Accounts seen in imported exports, with counts and the age of the newest export. Derived on read; nothing is stored."""
    accounts = rows(conn, f"""
        SELECT provider, account_ref, count(*) AS resources, max(last_exported_at) AS newest_export_at,
               count(*) FILTER (WHERE owner IS NULL) AS without_owner,
               count(*) FILTER (WHERE {AI_MATCH}) AS type_on_ai_list,
               bool_or(data_label = 'synthetic') AS has_synthetic, bool_or(data_label <> 'synthetic') AS has_imported
        FROM ai_cloud_resources GROUP BY provider, account_ref ORDER BY provider, account_ref LIMIT 500""")  # noqa: S608
    newest = {(a["provider"], a["account_ref"]): a["newest_export_at"] for a in accounts}
    stale = {(r["provider"], r["account_ref"]): r["n"] for r in rows(conn, """
        SELECT r.provider, r.account_ref, count(*) AS n FROM ai_cloud_resources r
        JOIN (SELECT provider, account_ref, max(last_exported_at) AS newest FROM ai_cloud_resources GROUP BY provider, account_ref) a
          ON a.provider = r.provider AND a.account_ref = r.account_ref
        WHERE r.last_exported_at < a.newest GROUP BY r.provider, r.account_ref LIMIT 500""")}
    now = one(conn, "SELECT now() AS now") or {}
    for a in accounts:
        a["not_in_newest_export"] = stale.get((a["provider"], a["account_ref"]), 0)
        a["newest_export_age_days"] = (now["now"] - newest[(a["provider"], a["account_ref"])]).days
        synthetic, imported = a.pop("has_synthetic"), a.pop("has_imported")
        a["data_label"] = "mixed" if synthetic and imported else "synthetic" if synthetic else "imported"
        a["gap"] = GAPS[a["provider"]]
    imports = rows(conn, """SELECT id, provider, format, file_sha256, exported_at, created_at AS imported_at, data_label, owner_tag,
                                   recorded, rejected, skipped FROM ai_cloud_imports ORDER BY seq DESC LIMIT 20""")
    return {"reader_version": READER_VERSION, "accounts": accounts, "imports": imports,
            "totals": {"accounts": len(accounts), "resources": sum(a["resources"] for a in accounts),
                       "without_owner": sum(a["without_owner"] for a in accounts),
                       "type_on_ai_list": sum(a["type_on_ai_list"] for a in accounts),
                       "not_in_newest_export": sum(a["not_in_newest_export"] for a in accounts)},
            "ai_type_rule": {"name": AI_TYPE_RULE, "prefixes": {k: list(v) for k, v in AI_TYPE_PREFIXES.items()},
                             "note": "The maintainers' list of type-name prefixes, not read from the providers' documentation and "
                                     "incomplete. A match says the type name is on the list, not how the resource is used."},
            "note": "Identifiers that operator-supplied export files listed on the day each export is said to have been taken. "
                    "Nothing was fetched and no cloud account is connected. An account or resource that is not here was not in a "
                    "file; that is not a statement that it does not exist. 'Not in the newest export' means a later file for the "
                    "same account did not list the resource; it may have been deleted, or the later export had a narrower scope. "
                    "No owner means the named owner tag was absent or no owner tag was named. This is an inventory, not coverage: "
                    "nothing here is monitored or protected because it is listed."}
