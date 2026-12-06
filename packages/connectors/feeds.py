"""Public / synthetic reference feed connectors and the idempotent sync routine."""
import json
import re
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import Connection

from packages.connectors.base import ConnectorSpec, RecordRejected
from packages.connectors.safe_fetch import fetch_json_bytes
from packages.core.db import execute, jdump, one, scalar
from packages.core.hashing import sha256_bytes, sha256_json

ROOT = Path(__file__).resolve().parents[2]
PARSER_VERSION = "feeds-1.0"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def _date(v: Any) -> date | None:
    if v in (None, ""):
        return None
    return date.fromisoformat(str(v))


class KevConnector:
    """CISA KEV catalog. Offline snapshot by default; live fetch only when explicitly enabled."""
    spec = ConnectorSpec(
        source_id="cisa-kev", version="1.0", title="CISA Known Exploited Vulnerabilities catalog",
        tenant_scope="shared-public", supported_event_classes=(), required_permissions=(),
        rate_limit="one request per sync", checkpoint_type="record-offset", data_classification="public",
        license="CC0 1.0 per CISA KEV page at retrieval; re-verify", integration_status="fixture-only",
        mode="offline-snapshot", freshness_slo_hours=72, allowed_hosts=("www.cisa.gov",))

    def __init__(self, snapshot_dir: Path | None = None, live: bool = False, raw: bytes | None = None):
        self.dir = snapshot_dir or ROOT / "fixtures/public/kev"
        self.live = live
        self._raw = raw
        self._doc: dict[str, Any] | None = None
        self.retrieved_at: datetime | None = None

    def load(self) -> bytes:
        if self._raw is None:
            if self.live:
                self._raw = fetch_json_bytes(KEV_URL, self.spec.allowed_hosts)
                self.retrieved_at = datetime.now(UTC)
            else:
                meta = json.loads((self.dir / "SNAPSHOT.json").read_text())
                self._raw = (self.dir / meta["file"]).read_bytes()
                self.retrieved_at = datetime.fromisoformat(meta["retrieved_at"].replace("Z", "+00:00"))
        if self.retrieved_at is None:
            self.retrieved_at = datetime.now(UTC)
        return self._raw

    def doc(self) -> dict[str, Any]:
        if self._doc is None:
            parsed = json.loads(self.load())
            if not isinstance(parsed, dict) or not isinstance(parsed.get("vulnerabilities"), list):
                raise RecordRejected("KEV document has no 'vulnerabilities' list")
            self._doc = parsed
        return self._doc

    def dataset_meta(self) -> dict[str, Any]:
        d = self.doc()
        released = d.get("dateReleased")
        return {"dataset_version": str(d.get("catalogVersion", "unknown")),
                "source_modified_at": datetime.fromisoformat(released.replace("Z", "+00:00")) if released else None,
                "uri": KEV_URL if self.live else f"file://fixtures/public/kev (from {KEV_URL})",
                "classification": "public", "license": self.spec.license}

    def discover_schema(self) -> dict[str, Any]:
        return {"required": ["cveID", "dateAdded"], "optional": ["vendorProject", "product",
                "vulnerabilityName", "shortDescription", "dueDate", "knownRansomwareCampaignUse", "cwes"]}

    def fetch(self, cursor: str | None, limit: int) -> tuple[list[dict[str, Any]], str | None]:
        items = self.doc()["vulnerabilities"]
        start = int(cursor or 0)
        page = items[start:start + limit]
        nxt = str(start + limit) if start + limit < len(items) else None
        return page, nxt

    def normalize(self, record: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(record, dict) or not CVE_RE.match(str(record.get("cveID", ""))):
            raise RecordRejected("missing or malformed cveID")
        try:
            added, due = _date(record.get("dateAdded")), _date(record.get("dueDate"))
        except ValueError as e:
            raise RecordRejected(f"malformed date: {e}") from e
        if added is None:
            raise RecordRejected("missing dateAdded")
        return {"external_id": record["cveID"], "namespace": "public",
                "title": record.get("vulnerabilityName"), "description": record.get("shortDescription"),
                "vendor": record.get("vendorProject"), "product": record.get("product"),
                "kev_listed": True, "kev_date_added": added, "kev_due_date": due,
                "cvss_score": None, "cvss_vector": None, "cvss_source": None, "epss": None,
                "epss_date": None, "affected": []}

    def health(self) -> dict[str, Any]:
        return {"mode": "live" if self.live else "offline-snapshot", "reachable": None}


class SyntheticAdvisoryConnector:
    """Clearly labelled synthetic advisories used by the offline demo and tests."""
    spec = ConnectorSpec(
        source_id="synthetic-advisories", version="1.0", title="Synthetic fixture advisories (not real)",
        tenant_scope="shared-public", supported_event_classes=(), required_permissions=(),
        rate_limit="n/a", checkpoint_type="record-offset", data_classification="synthetic",
        license="project fixture", integration_status="fixture-only", mode="offline-snapshot")

    def __init__(self, path: Path | None = None):
        self.path = path or ROOT / "fixtures/synthetic/advisories.json"
        self._raw: bytes | None = None
        self.retrieved_at = datetime.now(UTC)

    def load(self) -> bytes:
        if self._raw is None:
            self._raw = self.path.read_bytes()
        return self._raw

    def doc(self) -> dict[str, Any]:
        return json.loads(self.load())

    def dataset_meta(self) -> dict[str, Any]:
        d = self.doc()
        return {"dataset_version": d["dataset_version"], "source_modified_at": None,
                "uri": "file://fixtures/synthetic/advisories.json", "classification": "synthetic",
                "license": d["license"]}

    def discover_schema(self) -> dict[str, Any]:
        return {"required": ["external_id", "affected"]}

    def fetch(self, cursor: str | None, limit: int) -> tuple[list[dict[str, Any]], str | None]:
        items = self.doc()["advisories"]
        start = int(cursor or 0)
        return items[start:start + limit], (str(start + limit) if start + limit < len(items) else None)

    def normalize(self, record: dict[str, Any]) -> dict[str, Any]:
        ext = str(record.get("external_id", ""))
        if not ext.startswith("FIXTURE-ADV-"):
            raise RecordRejected("synthetic advisories must use the FIXTURE-ADV- prefix")
        return {"external_id": ext, "namespace": "synthetic", "title": record.get("title"),
                "description": record.get("description"), "vendor": None, "product": None,
                "kev_listed": bool(record.get("kev_listed")), "kev_date_added": _date(record.get("kev_date_added")),
                "kev_due_date": None, "cvss_score": record.get("cvss_score"),
                "cvss_vector": record.get("cvss_vector"), "cvss_source": record.get("cvss_source"),
                "epss": record.get("epss"), "epss_date": _date(record.get("epss_date")),
                "affected": record.get("affected") or []}

    def health(self) -> dict[str, Any]:
        return {"mode": "offline-snapshot", "reachable": None}


def get_connector(connector_id: str, live: bool = False) -> Any:
    if connector_id == "cisa-kev":
        return KevConnector(live=live)
    if connector_id == "synthetic-advisories":
        return SyntheticAdvisoryConnector()
    raise KeyError(connector_id)


FEED_IDS = ("cisa-kev", "synthetic-advisories")

_UPSERT = """
INSERT INTO vulnerabilities (external_id, namespace, title, description, vendor, product, cvss_score,
   cvss_vector, cvss_source, epss, epss_date, kev_listed, kev_date_added, kev_due_date, kev_dataset_id,
   affected, dataset_id, record_hash)
VALUES (:external_id, :namespace, :title, :description, :vendor, :product, :cvss_score, :cvss_vector,
   :cvss_source, :epss, :epss_date, :kev_listed, :kev_date_added, :kev_due_date,
   CASE WHEN :kev_listed THEN CAST(:dataset_id AS uuid) END, CAST(:affected AS jsonb), :dataset_id, :record_hash)
ON CONFLICT (external_id) DO UPDATE SET
   title = coalesce(EXCLUDED.title, vulnerabilities.title),
   description = coalesce(EXCLUDED.description, vulnerabilities.description),
   vendor = coalesce(EXCLUDED.vendor, vulnerabilities.vendor),
   product = coalesce(EXCLUDED.product, vulnerabilities.product),
   kev_listed = EXCLUDED.kev_listed, kev_date_added = EXCLUDED.kev_date_added,
   kev_due_date = EXCLUDED.kev_due_date, kev_dataset_id = EXCLUDED.kev_dataset_id,
   record_hash = EXCLUDED.record_hash, updated_at = now()
WHERE vulnerabilities.namespace = EXCLUDED.namespace
  AND vulnerabilities.record_hash IS DISTINCT FROM EXCLUDED.record_hash
"""


def sync_feed(conn: Connection, tenant_id: str, connector: Any, page_size: int = 500) -> dict[str, Any]:
    """Idempotent load. The whole sync is one transaction, so the checkpoint (connector_state) is
    only persisted together with the durable record writes. Malformed records are quarantined."""
    raw = connector.load()
    digest = sha256_bytes(raw)
    meta = connector.dataset_meta()
    src = connector.spec.source_id
    existing = one(conn, "SELECT id FROM reference_datasets WHERE source_id = :s AND sha256 = :h",
                   s=src, h=digest)
    result: dict[str, Any] = {"connector_id": src, "sha256": digest, "dataset_version": meta["dataset_version"]}
    if existing:
        ds_id = str(existing["id"])
        result.update(status="unchanged", upserted=0, quarantined=0)
    else:
        cursor: str | None = None
        accepted: list[dict[str, Any]] = []
        quarantined = 0
        while True:
            page, nxt = connector.fetch(cursor, page_size)
            for rec in page:
                try:
                    accepted.append(connector.normalize(rec))
                except RecordRejected as e:
                    quarantined += 1
                    execute(conn, """INSERT INTO quarantine (tenant_id, kind, reason, raw, raw_sha256)
                                     VALUES (:t, :k, :r, CAST(:raw AS jsonb), :h)""",
                            t=tenant_id, k=f"feed:{src}", r=str(e), raw=jdump(rec), h=sha256_json(rec))
            if nxt is None:
                break
            cursor = nxt
        ds_id = str(scalar(conn, """INSERT INTO reference_datasets (source_id, dataset_version, classification,
              uri, retrieved_at, source_modified_at, parser_version, sha256, license, record_count)
              VALUES (:s, :v, :c, :u, :ra, :sm, :pv, :h, :l, :n) RETURNING id""",
              s=src, v=meta["dataset_version"], c=meta["classification"], u=meta["uri"],
              ra=connector.retrieved_at, sm=meta["source_modified_at"], pv=PARSER_VERSION, h=digest,
              l=meta["license"], n=len(accepted)))
        upserted = 0
        for rec in accepted:
            params = {**rec, "affected": jdump(rec["affected"]), "dataset_id": ds_id,
                      "record_hash": sha256_json(rec)}
            upserted += execute(conn, _UPSERT, **params)
        result.update(status="loaded", upserted=upserted, quarantined=quarantined, records=len(accepted))
    execute(conn, """INSERT INTO connector_state (tenant_id, connector_id, status, last_cursor, last_sync_at,
                       dataset_id, last_error)
                     VALUES (:t, :c, 'ok', :cur, now(), :d, NULL)
                     ON CONFLICT (tenant_id, connector_id) DO UPDATE SET status = 'ok',
                       last_cursor = EXCLUDED.last_cursor, last_sync_at = now(), dataset_id = EXCLUDED.dataset_id,
                       last_error = NULL, updated_at = now(), version = connector_state.version + 1""",
            t=tenant_id, c=src, cur=digest, d=ds_id)
    result["dataset_id"] = ds_id
    return result
