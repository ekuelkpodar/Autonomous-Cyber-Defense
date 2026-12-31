"""Public / synthetic reference feed connectors and the idempotent sync routine."""
import json
import re
import time
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import Connection

from packages.connectors.base import ConnectorSpec, RecordRejected, RecordWithdrawn
from packages.connectors.cpe import affected_from_nvd
from packages.connectors.safe_fetch import fetch_json_bytes
from packages.core import storable, telemetry
from packages.core.db import execute, jdump, one, scalar
from packages.core.hashing import sha256_bytes, sha256_json

ROOT = Path(__file__).resolve().parents[2]
PARSER_VERSION = "feeds-1.2"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def _date(v: Any) -> date | None:
    if v in (None, ""):
        return None
    return date.fromisoformat(str(v))


def _text(v: Any, what: str) -> str | None:
    """A text field of a record, or a refusal: a value of another type sets the record aside. Whether the text can be
    stored is checked once for the whole row (``accept``)."""
    if v is None:
        return None
    if not isinstance(v, str):
        raise RecordRejected(f"'{what}' is not text")
    return v


def _released(v: Any, what: str) -> datetime | None:
    """The file's own timestamp, or a refusal of the file."""
    try:
        return _ts(v)
    except (TypeError, ValueError, AttributeError):
        raise RecordRejected(f"malformed {what}") from None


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
        return {"dataset_version": storable.text(str(d.get("catalogVersion", "unknown")))[:100],
                "source_modified_at": _released(d.get("dateReleased"), "dateReleased"),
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
                "title": _text(record.get("vulnerabilityName"), "vulnerabilityName"),
                "description": _text(record.get("shortDescription"), "shortDescription"),
                "vendor": _text(record.get("vendorProject"), "vendorProject"), "product": _text(record.get("product"), "product"),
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
        for field, top in (("cvss_score", 10), ("epss", 1)):
            v = record.get(field)
            if v is not None and (isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v <= top):
                raise RecordRejected(f"{field} is not a number between 0 and {top}")
        return {"external_id": ext, "namespace": "synthetic", "title": record.get("title"),
                "description": record.get("description"), "vendor": None, "product": None,
                "kev_listed": bool(record.get("kev_listed")), "kev_date_added": _date(record.get("kev_date_added")),
                "kev_due_date": None, "cvss_score": record.get("cvss_score"),
                "cvss_vector": record.get("cvss_vector"), "cvss_source": record.get("cvss_source"),
                "epss": record.get("epss"), "epss_date": _date(record.get("epss_date")),
                "affected": record.get("affected") or []}

    def health(self) -> dict[str, Any]:
        return {"mode": "offline-snapshot", "reachable": None}


NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_NOTICE = "This product uses data from the NVD API but is not endorsed or certified by the NVD."
_CVSS_KEYS = (("cvssMetricV31", "3.1"), ("cvssMetricV40", "4.0"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0"))


def _snapshot(directory: Path) -> tuple[bytes, datetime]:
    meta = json.loads((directory / "SNAPSHOT.json").read_text())
    return (directory / meta["file"]).read_bytes(), datetime.fromisoformat(meta["retrieved_at"].replace("Z", "+00:00"))


def _ts(v: Any) -> datetime | None:
    if not v:
        return None
    d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    return d if d.tzinfo else d.replace(tzinfo=UTC)  # NVD timestamps are UTC without an offset


# A record NVD has rejected: the applicability an earlier NVD copy gave it is emptied, as for a withdrawn OSV record.
# Only a row NVD loaded, and never one that is newer than the rejection. Nothing else of the row is touched.
RETRACT_NVD_SQL = """
UPDATE vulnerabilities SET affected = '[]'::jsonb, updated_at = now()
WHERE external_id = :e AND namespace = 'public' AND affected <> '[]'::jsonb
  AND dataset_id IN (SELECT id FROM reference_datasets WHERE source_id = 'nvd-cve')
  AND (source_modified_at IS NULL OR CAST(:m AS timestamptz) IS NULL OR source_modified_at <= CAST(:m AS timestamptz))"""


def retract_nvd(conn: Connection, e: RecordWithdrawn) -> int:
    return execute(conn, RETRACT_NVD_SQL, e=e.external_id, m=e.modified)


class NvdConnector:
    """NVD CVE API 2.0 records: description, CVSS and CPE applicability.

    Offline: a bundled SUBSET of real records. Live (only when explicitly enabled): CVEs modified
    in the last ``window_days`` (the API allows at most 120), paged, with a pause between pages to
    stay inside the public unauthenticated rate limit. No API key is read. KEV status is never
    taken from NVD; the CISA KEV connector is the only authority for it.
    """
    spec = ConnectorSpec(
        source_id="nvd-cve", version="1.0", title="NVD CVE records (CVSS + CPE applicability)",
        tenant_scope="shared-public", supported_event_classes=(), required_permissions=(),
        rate_limit="5 requests / 30 s unauthenticated; 6.5 s pause between pages", checkpoint_type="record-offset",
        data_classification="public", license="NVD data is public domain per NIST; re-verify. " + NVD_NOTICE,
        integration_status="fixture-only", mode="offline-snapshot", freshness_slo_hours=168,
        allowed_hosts=("services.nvd.nist.gov",))

    def __init__(self, snapshot_dir: Path | None = None, live: bool = False, raw: bytes | None = None,
                 window_days: int = 7, max_pages: int = 20, page_pause_s: float = 6.5,
                 fetch: Callable[[str, tuple[str, ...]], bytes] | None = None, now: datetime | None = None):
        self.dir = snapshot_dir or ROOT / "fixtures/public/nvd"
        self.live, self._raw, self._doc = live, raw, None
        self.window_days, self.max_pages, self.page_pause_s = min(max(window_days, 1), 120), max_pages, page_pause_s
        self._fetch, self._now = fetch or fetch_json_bytes, now
        self.retrieved_at: datetime | None = None

    def _live_window(self) -> bytes:
        end = self._now or datetime.now(UTC)
        start = end - timedelta(days=self.window_days)
        fmt = "%Y-%m-%dT%H:%M:%S.000Z"
        items: list[Any] = []
        index, total, stamp = 0, None, None
        for page in range(self.max_pages):
            if page:
                time.sleep(self.page_pause_s)
            url = (f"{NVD_URL}?lastModStartDate={start.strftime(fmt)}&lastModEndDate={end.strftime(fmt)}"
                   f"&startIndex={index}")
            doc = json.loads(self._fetch(url, self.spec.allowed_hosts))
            if not isinstance(doc, dict) or not isinstance(doc.get("vulnerabilities"), list):
                raise RecordRejected("NVD response has no 'vulnerabilities' list")
            items.extend(doc["vulnerabilities"])
            total, stamp = int(doc.get("totalResults", len(items))), doc.get("timestamp")
            index += len(doc["vulnerabilities"])
            if index >= total or not doc["vulnerabilities"]:
                break
        else:
            # Never load a silently truncated window as if it were complete.
            raise RecordRejected(f"NVD window needs more than {self.max_pages} pages ({total} records); narrow it")
        merged = {"format": "NVD_CVE", "version": "2.0", "timestamp": stamp, "totalResults": len(items),
                  "window": {"lastModStartDate": start.strftime(fmt), "lastModEndDate": end.strftime(fmt)},
                  "vulnerabilities": items}
        return json.dumps(merged, separators=(",", ":"), sort_keys=True).encode()

    def load(self) -> bytes:
        if self._raw is None:
            if self.live:
                self._raw, self.retrieved_at = self._live_window(), datetime.now(UTC)
            else:
                self._raw, self.retrieved_at = _snapshot(self.dir)
        if self.retrieved_at is None:
            self.retrieved_at = datetime.now(UTC)
        return self._raw

    def doc(self) -> dict[str, Any]:
        if self._doc is None:
            parsed = json.loads(self.load())
            if not isinstance(parsed, dict) or not isinstance(parsed.get("vulnerabilities"), list):
                raise RecordRejected("NVD document has no 'vulnerabilities' list")
            self._doc = parsed
        return self._doc

    def dataset_meta(self) -> dict[str, Any]:
        d = self.doc()
        kind = "modified-window" if d.get("window") else "subset"
        stamp = d.get("timestamp")
        when = _released(stamp, "timestamp")
        return {"dataset_version": f"{kind}:{storable.text(stamp)[:60] if isinstance(stamp, str) and when else 'unknown'}",
                "source_modified_at": when,
                "uri": NVD_URL if self.live else f"file://fixtures/public/nvd (from {NVD_URL})",
                "classification": "public", "license": self.spec.license}

    def discover_schema(self) -> dict[str, Any]:
        return {"required": ["cve.id"], "optional": ["cve.descriptions", "cve.metrics", "cve.configurations",
                                                     "cve.lastModified", "cve.vulnStatus"]}

    def fetch(self, cursor: str | None, limit: int) -> tuple[list[dict[str, Any]], str | None]:
        items = self.doc()["vulnerabilities"]
        start = int(cursor or 0)
        return items[start:start + limit], (str(start + limit) if start + limit < len(items) else None)

    def normalize(self, record: dict[str, Any]) -> dict[str, Any]:
        cve = record.get("cve") if isinstance(record, dict) else None
        if not isinstance(cve, dict) or not CVE_RE.match(str(cve.get("id", ""))):
            raise RecordRejected("missing or malformed cve.id")
        if cve.get("vulnStatus") == "Rejected":
            try:
                when = _ts(cve.get("lastModified"))
            except (TypeError, ValueError):
                when = None
            raise RecordWithdrawn("CVE record is marked Rejected by NVD", cve["id"], when)
        try:
            modified = _ts(cve.get("lastModified"))
            score = vector = source = None
            metrics = cve.get("metrics") or {}
            for key, ver in _CVSS_KEYS:
                entries = metrics.get(key) or []
                pick = next((m for m in entries if m.get("type") == "Primary"), entries[0] if entries else None)
                if pick:
                    score, vector = float(pick["cvssData"]["baseScore"]), pick["cvssData"].get("vectorString")
                    source = f"nvd:{pick.get('source', 'unknown')}:cvss{ver}"
                    break
            affected = affected_from_nvd(cve.get("configurations") or [])
            desc = next((d.get("value") for d in cve.get("descriptions") or [] if d.get("lang") == "en"), None)
        except (KeyError, TypeError, ValueError, AttributeError, IndexError) as e:
            raise RecordRejected(f"malformed NVD record: {type(e).__name__}") from e
        if score is not None and not 0 <= score <= 10:
            raise RecordRejected("CVSS base score out of range")
        desc, vector = _text(desc, "description"), _text(vector, "vectorString")
        return {"external_id": cve["id"], "namespace": "public", "title": None, "description": desc,
                "vendor": None, "product": None, "kev_listed": False, "kev_date_added": None, "kev_due_date": None,
                "cvss_score": score, "cvss_vector": vector, "cvss_source": source, "epss": None, "epss_date": None,
                "affected": affected, "source_modified_at": modified}

    def health(self) -> dict[str, Any]:
        return {"mode": "live" if self.live else "offline-snapshot", "reachable": None}

    # NVD owns description, CVSS and applicability. It never touches the KEV or EPSS columns.
    upsert_sql = """
INSERT INTO vulnerabilities (external_id, namespace, description, cvss_score, cvss_vector, cvss_source,
   affected, dataset_id, source_modified_at, record_hash)
VALUES (:external_id, :namespace, :description, :cvss_score, :cvss_vector, :cvss_source,
   CAST(:affected AS jsonb), :dataset_id, :source_modified_at, :record_hash)
ON CONFLICT (external_id) DO UPDATE SET
   description = coalesce(EXCLUDED.description, vulnerabilities.description),
   cvss_score = EXCLUDED.cvss_score, cvss_vector = EXCLUDED.cvss_vector, cvss_source = EXCLUDED.cvss_source,
   affected = EXCLUDED.affected, dataset_id = EXCLUDED.dataset_id,
   source_modified_at = EXCLUDED.source_modified_at, record_hash = EXCLUDED.record_hash, updated_at = now()
WHERE vulnerabilities.namespace = EXCLUDED.namespace
  AND (vulnerabilities.source_modified_at IS NULL OR EXCLUDED.source_modified_at IS NULL
       OR vulnerabilities.source_modified_at <= EXCLUDED.source_modified_at)
"""


class EpssConnector:
    """FIRST EPSS scores for CVEs already known to the platform. Bundled subset only: there is no
    live mode yet, so the scores are as old as the snapshot and the UI reports them as stale."""
    spec = ConnectorSpec(
        source_id="first-epss", version="1.0", title="FIRST EPSS exploit-prediction scores (subset)",
        tenant_scope="shared-public", supported_event_classes=(), required_permissions=(),
        rate_limit="n/a (offline)", checkpoint_type="record-offset", data_classification="public",
        license="FIRST EPSS; free to use with attribution per first.org/epss at retrieval; re-verify",
        integration_status="fixture-only", mode="offline-snapshot", freshness_slo_hours=48)

    def __init__(self, snapshot_dir: Path | None = None, raw: bytes | None = None):
        self.dir = snapshot_dir or ROOT / "fixtures/public/epss"
        self._raw, self._doc = raw, None
        self.retrieved_at: datetime | None = None

    def load(self) -> bytes:
        if self._raw is None:
            self._raw, self.retrieved_at = _snapshot(self.dir)
        if self.retrieved_at is None:
            self.retrieved_at = datetime.now(UTC)
        return self._raw

    def doc(self) -> dict[str, Any]:
        if self._doc is None:
            parsed = json.loads(self.load())
            if not isinstance(parsed, dict) or not isinstance(parsed.get("data"), list):
                raise RecordRejected("EPSS document has no 'data' list")
            self._doc = parsed
        return self._doc

    def dataset_meta(self) -> dict[str, Any]:
        dates = sorted({str(r.get("date")) for r in self.doc()["data"] if isinstance(r, dict) and r.get("date")})
        return {"dataset_version": f"subset:{dates[-1] if dates else 'unknown'}", "source_modified_at": None,
                "uri": "file://fixtures/public/epss (from https://api.first.org/data/v1/epss)",
                "classification": "public", "license": self.spec.license}

    def discover_schema(self) -> dict[str, Any]:
        return {"required": ["cve", "epss", "date"], "optional": ["percentile"]}

    def fetch(self, cursor: str | None, limit: int) -> tuple[list[dict[str, Any]], str | None]:
        items = self.doc()["data"]
        start = int(cursor or 0)
        return items[start:start + limit], (str(start + limit) if start + limit < len(items) else None)

    def normalize(self, record: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(record, dict) or not CVE_RE.match(str(record.get("cve", ""))):
            raise RecordRejected("missing or malformed cve")
        try:
            value, day = float(record["epss"]), _date(record["date"])
        except (KeyError, TypeError, ValueError) as e:
            raise RecordRejected(f"malformed EPSS record: {type(e).__name__}") from e
        if day is None or not 0 <= value <= 1:
            raise RecordRejected("EPSS score outside 0..1 or missing date")
        return {"external_id": record["cve"], "epss": value, "epss_date": day, "affected": []}

    def health(self) -> dict[str, Any]:
        return {"mode": "offline-snapshot", "reachable": None}

    # Scores are attached to known vulnerabilities only; an older score never replaces a newer one.
    # Re-applied on every sync so that scores reach vulnerabilities that were loaded afterwards.
    always_apply = True
    upsert_sql = """
UPDATE vulnerabilities SET epss = :epss, epss_date = :epss_date, updated_at = now()
WHERE external_id = :external_id AND namespace = 'public'
  AND (epss_date IS NULL OR epss_date <= :epss_date)
  AND (epss IS DISTINCT FROM :epss OR epss_date IS DISTINCT FROM :epss_date)
"""


def get_connector(connector_id: str, live: bool = False) -> Any:
    if connector_id == "cisa-kev":
        return KevConnector(live=live)
    if connector_id == "synthetic-advisories":
        return SyntheticAdvisoryConnector()
    if connector_id == "nvd-cve":
        return NvdConnector(live=live)
    if connector_id == "first-epss":
        return EpssConnector()
    if connector_id == "osv":
        from packages.connectors.osv import OsvConnector
        return OsvConnector()
    if connector_id in ("mitre-attack", "mitre-d3fend"):
        from packages.connectors.mitre import AttackConnector, D3fendConnector
        return AttackConnector() if connector_id == "mitre-attack" else D3fendConnector()
    raise KeyError(connector_id)


# Order matters for a first load: EPSS only annotates vulnerabilities that already exist.
FEED_IDS = ("cisa-kev", "synthetic-advisories", "nvd-cve", "first-epss", "osv", "mitre-attack", "mitre-d3fend")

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


def accept(connector: Any, record: Any) -> dict[str, Any]:
    """One record as a row, or ``RecordRejected``. A reader that lets through text PostgreSQL cannot hold would stop the whole
    load at the write, so that is checked here for every source, whatever the reader itself checks."""
    row = connector.normalize(record)
    if storable.problem(row):
        raise RecordRejected("record contains text or a number that cannot be stored")
    return row


def described(connector: Any) -> dict[str, Any]:
    """The dataset's description with a version text that can be stored."""
    meta = connector.dataset_meta()
    return {**meta, "dataset_version": storable.text(str(meta["dataset_version"]))[:200]}


def sync_feed(conn: Connection, tenant_id: str, connector: Any, page_size: int = 500) -> dict[str, Any]:
    """Idempotent load. The whole sync is one transaction, so the checkpoint (connector_state) is
    only persisted together with the durable record writes. Malformed records are quarantined."""
    raw = connector.load()
    digest = sha256_bytes(raw)
    meta = described(connector)
    src = connector.spec.source_id
    existing = one(conn, "SELECT id FROM reference_datasets WHERE source_id = :s AND sha256 = :h",
                   s=src, h=digest)
    result: dict[str, Any] = {"connector_id": src, "sha256": digest, "dataset_version": meta["dataset_version"]}
    reapply = bool(existing) and getattr(connector, "always_apply", False)
    if existing and not reapply:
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
                    accepted.append(accept(connector, rec))
                except RecordRejected as e:
                    if isinstance(e, RecordWithdrawn) and src == "nvd-cve":
                        result["retracted"] = result.get("retracted", 0) + retract_nvd(conn, e)
                    quarantined += 1
                    if not reapply:  # already quarantined when this dataset was first loaded
                        execute(conn, """INSERT INTO quarantine (tenant_id, kind, reason, raw, raw_sha256)
                                         VALUES (:t, :k, :r, CAST(:raw AS jsonb), :h)""",
                                t=tenant_id, k=f"feed:{src}", r=storable.text(str(e))[:1000], raw=jdump(storable.scrub(rec)),
                                h=sha256_json(rec))
            if nxt is None:
                break
            cursor = nxt
        ds_id = str(existing["id"]) if existing else str(scalar(conn, """INSERT INTO reference_datasets
              (source_id, dataset_version, classification, uri, retrieved_at, source_modified_at, parser_version,
               sha256, license, record_count)
              VALUES (:s, :v, :c, :u, :ra, :sm, :pv, :h, :l, :n) RETURNING id""",
              s=src, v=meta["dataset_version"], c=meta["classification"], u=meta["uri"],
              ra=connector.retrieved_at, sm=meta["source_modified_at"], pv=PARSER_VERSION, h=digest,
              l=meta["license"], n=len(accepted)))
        upserted = 0
        sql = getattr(connector, "upsert_sql", _UPSERT)
        for rec in accepted:
            params = {**rec, "dataset_id": ds_id, "record_hash": sha256_json(rec)}
            if "affected" in rec:
                params["affected"] = jdump(rec["affected"])
            upserted += execute(conn, sql, **params)
        status = "loaded" if not existing else ("reapplied" if upserted else "unchanged")
        result.update(status=status, upserted=upserted, quarantined=quarantined, records=len(accepted))
    execute(conn, """INSERT INTO connector_state (tenant_id, connector_id, status, last_cursor, last_sync_at,
                       dataset_id, last_error)
                     VALUES (:t, :c, 'ok', :cur, now(), :d, NULL)
                     ON CONFLICT (tenant_id, connector_id) DO UPDATE SET status = 'ok',
                       last_cursor = EXCLUDED.last_cursor, last_sync_at = now(), dataset_id = EXCLUDED.dataset_id,
                       last_error = NULL, updated_at = now(), version = connector_state.version + 1""",
            t=tenant_id, c=src, cur=digest, d=ds_id)
    result["dataset_id"] = ds_id
    telemetry.count("acip.feed.syncs", source=src, status=result.get("status"))
    return result
