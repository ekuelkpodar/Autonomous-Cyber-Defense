"""Advisories in the OSV schema (https://ossf.github.io/osv-schema/), keyed by package URL.

This is what lets an SBOM component without a CPE be matched: an OSV record names the package
(ecosystem + name, often with a package URL) and gives version ranges as events.

Nothing here talks to the network. Two ways in:

* ``OsvConnector`` reads the bundled fixture, which is SYNTHETIC: the packages and identifiers do
  not exist. It only accepts ``FIXTURE-OSV-`` ids.
* ``import_path`` loads OSV files an operator downloaded themselves (a record, a list of records,
  a ``{"vulns": [...]}`` document, a ``.zip`` of records as OSV publishes per ecosystem, or a
  directory of those) into the shared public reference tables.

How a record maps onto the matcher's affected entries (packages/detection/matching.py):

* one entry per version interval, with ``purl`` (and ``product``, which the
  ``vulnerability_products`` index is built from) set to the package URL without version;
* ``introduced`` -> ``version_start_including`` (``0`` means no lower bound), ``fixed`` and
  ``limit`` -> ``version_end_excluding``, ``last_affected`` -> ``version_end_including``; an
  interval with neither bound is an explicit all-versions statement;
* the ``versions`` list becomes one entry matched by exact string;
* GIT ranges (commit hashes) are not used: the inventory records versions, not commits.

Limits, stated so nobody reads more into a match: versions are compared as dotted numbers, so a
pre-release, an epoch or a distribution revision is undecidable and yields a candidate, never a
confirmed finding; ``ecosystem_specific`` and ``database_specific`` conditions are ignored; a CVSS
vector is kept but no score is computed from it; and a record whose id another source already
holds (an OSV record published under a CVE id that NVD has loaded) is left to that source.

``aliases`` are kept. When an alias names a record another source holds (usually the CVE), the
matcher records the finding against that record, so one vulnerability gives one finding.
"""
import hashlib
import json
import re
import time
import zipfile
from collections import Counter
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import Connection

from packages.connectors.base import ConnectorSpec, RecordRejected
from packages.connectors.sbom import purl_base
from packages.core import storable
from packages.core.db import execute, execute_many, jdump, one, scalar
from packages.core.hashing import sha256_json

ROOT = Path(__file__).resolve().parents[2]
PARSER_VERSION = "osv-1.1"
SOURCE_ID = "osv"
FIXTURE_PREFIX = "FIXTURE-OSV-"
MAX_AFFECTED_CHARS = 1_000_000
MAX_MEMBER_BYTES = 64 << 20
_ID = re.compile(r"[A-Za-z][A-Za-z0-9]{0,20}-[A-Za-z0-9._:\-]{1,80}")
_RANGE_TYPES = ("SEMVER", "ECOSYSTEM")
# OSV ecosystem name -> package URL type, for records that name a package without a package URL.
ECOSYSTEM_PURL_TYPE = {
    "npm": "npm", "pypi": "pypi", "maven": "maven", "go": "golang", "crates.io": "cargo", "nuget": "nuget",
    "rubygems": "gem", "packagist": "composer", "hex": "hex", "pub": "pub",
}

# OSV owns the rows it created. A row another source holds is not touched, and an older copy of a
# record never replaces a newer one.
UPSERT_SQL = """
INSERT INTO vulnerabilities (external_id, namespace, title, description, cvss_vector, cvss_source,
   affected, aliases, dataset_id, source_modified_at, record_hash)
VALUES (:external_id, :namespace, :title, :description, :cvss_vector, :cvss_source,
   CAST(:affected AS jsonb), CAST(:aliases AS text[]), :dataset_id, :source_modified_at, :record_hash)
ON CONFLICT (external_id) DO UPDATE SET
   title = EXCLUDED.title, description = EXCLUDED.description, cvss_vector = EXCLUDED.cvss_vector,
   cvss_source = EXCLUDED.cvss_source, affected = EXCLUDED.affected, aliases = EXCLUDED.aliases,
   dataset_id = EXCLUDED.dataset_id,
   source_modified_at = EXCLUDED.source_modified_at, record_hash = EXCLUDED.record_hash, updated_at = now()
WHERE vulnerabilities.namespace = EXCLUDED.namespace
  AND vulnerabilities.dataset_id IN (SELECT id FROM reference_datasets WHERE source_id = 'osv')
  AND vulnerabilities.record_hash IS DISTINCT FROM EXCLUDED.record_hash
  AND (vulnerabilities.source_modified_at IS NULL OR EXCLUDED.source_modified_at IS NULL
       OR vulnerabilities.source_modified_at <= EXCLUDED.source_modified_at)
"""


class OsvFileError(ValueError):
    """The file is not usable OSV data. Nothing from it is loaded."""


def _ts(v: Any) -> datetime | None:
    if not v:
        return None
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        raise RecordRejected("malformed timestamp") from None
    return d if d.tzinfo else d.replace(tzinfo=UTC)


def package_key(package: Any) -> str | None:
    """The comparison key for an OSV ``package`` object: its package URL when it gives one,
    otherwise one derived from ecosystem and name for the ecosystems where that is unambiguous."""
    if not isinstance(package, dict):
        return None
    if package.get("purl"):
        return purl_base(str(package["purl"]))
    name, eco = package.get("name"), str(package.get("ecosystem") or "").split(":")[0].lower()
    ptype = ECOSYSTEM_PURL_TYPE.get(eco)
    if not ptype or not isinstance(name, str) or not name.strip():
        return None
    path = name.strip().replace(":", "/") if ptype == "maven" else name.strip()
    return purl_base(f"pkg:{ptype}/{path}")


def _intervals(events: Any) -> list[dict[str, Any]]:
    """Turn an OSV event list into version intervals.

    OSV evaluates events in version order, not file order. Sorting needs each ecosystem's own ordering, which is not
    applied here; the one case that needs none is "introduced: 0", the lowest version in every scheme, which is
    therefore read first wherever the file puts it. Without that, a file that lists a fix before it would be read as
    "every version affected", and one that lists a later start before it would lose the versions below that start."""
    out: list[dict[str, Any]] = []
    start: str | None = None
    listed = events if isinstance(events, list) else []
    zero_first = sorted(listed, key=lambda ev: not (isinstance(ev, dict) and str(ev.get("introduced", "")).strip() == "0"))
    for ev in zero_first:
        if not isinstance(ev, dict) or len(ev) != 1:
            raise RecordRejected("a range event must have exactly one key")
        (kind, value), = ev.items()
        if not isinstance(value, str) or not value.strip() or len(value) > 100:
            raise RecordRejected("a range event has no usable version")
        value = value.strip()
        if kind == "introduced":
            start = value if start is None else start
        elif kind in ("fixed", "limit", "last_affected"):
            if start is None:
                continue
            bound = "version_end_including" if kind == "last_affected" else "version_end_excluding"
            out.append({**({} if start == "0" else {"version_start_including": start}), bound: value})
            start = None
        else:
            raise RecordRejected("unknown range event")
    if start is not None:
        out.append({"all_versions": True} if start == "0" else {"version_start_including": start})
    return out


def affected_from_osv(record: dict[str, Any]) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    affected = record.get("affected")
    if affected is None:
        return entries
    if not isinstance(affected, list):
        raise RecordRejected("'affected' must be a list")
    for item in affected:
        if not isinstance(item, dict):
            raise RecordRejected("an 'affected' entry must be an object")
        key = package_key(item.get("package"))
        if key is None:
            continue  # no package this platform can identify (for example a git-only record)
        base = {"purl": key, "product": key, "ecosystem": str(item["package"].get("ecosystem") or "")[:60] or None}
        ranges = item.get("ranges") or []
        if not isinstance(ranges, list):
            raise RecordRejected("'ranges' must be a list")
        for rng in ranges:
            if not isinstance(rng, dict):
                raise RecordRejected("a range must be an object")
            if not isinstance(rng.get("type"), str) or rng["type"] not in _RANGE_TYPES:
                continue
            entries += [{**base, "range_type": rng["type"], **iv} for iv in _intervals(rng.get("events"))]
        versions = item.get("versions") or []
        if not isinstance(versions, list) or any(not isinstance(v, str) for v in versions):
            raise RecordRejected("'versions' must be a list of strings")
        if versions:
            entries.append({**base, "versions": sorted({v.strip() for v in versions if v.strip()})})
    return entries


def normalize_osv(record: Any, synthetic: bool) -> dict[str, Any]:
    """One OSV record as a row for ``UPSERT_SQL``. A withdrawn record is kept with no affected
    packages, so findings that rested on it close at the next re-match."""
    if not isinstance(record, dict):
        raise RecordRejected("record is not an object")
    ext = record.get("id")
    if not isinstance(ext, str) or not _ID.fullmatch(ext):
        raise RecordRejected("missing or malformed id")
    if ext.startswith(FIXTURE_PREFIX) != synthetic:
        raise RecordRejected("the bundled fixture takes only FIXTURE-OSV- ids, and an imported file must not use them")
    affected = [] if record.get("withdrawn") else affected_from_osv(record)
    if len(jdump(affected)) > MAX_AFFECTED_CHARS:
        raise RecordRejected("affected data exceeds the size limit")
    text = {k: (str(record[k])[:20000] if record.get(k) else None) for k in ("summary", "details")}
    if any("\x00" in (v or "") for v in text.values()) or "\\u0000" in jdump(affected):
        raise RecordRejected("record contains a NUL character")
    if storable.problem([text, affected]):
        raise RecordRejected("record contains text that cannot be stored")
    listed = record.get("aliases") or []
    if not isinstance(listed, list):
        raise RecordRejected("'aliases' must be a list")
    # Identifiers the source says name the same vulnerability. A withdrawn record claims nothing.
    aliases = [] if record.get("withdrawn") else sorted({a for a in listed if isinstance(a, str) and _ID.fullmatch(a) and a != ext})[:50]
    severity = record.get("severity") or []
    if not isinstance(severity, list):
        raise RecordRejected("'severity' must be a list")
    vector = next((str(s.get("score"))[:200] for s in severity
                   if isinstance(s, dict) and str(s.get("type", "")).startswith("CVSS_V") and s.get("score")), None)
    if vector is not None and storable.problem(vector):
        raise RecordRejected("the severity vector is not text that can be stored")
    return {"external_id": ext, "namespace": "synthetic" if synthetic else "public", "title": text["summary"],
            "description": text["details"], "cvss_vector": vector, "cvss_source": "osv" if vector else None,
            "affected": affected, "aliases": aliases, "source_modified_at": _ts(record.get("modified"))}


class OsvConnector:
    """The bundled OSV-schema fixture. Synthetic: no package or identifier in it exists."""
    spec = ConnectorSpec(
        source_id=SOURCE_ID, version="1.0", title="OSV-schema advisories by package URL (bundled data is a synthetic fixture)",
        tenant_scope="shared-public", supported_event_classes=(), required_permissions=(),
        rate_limit="n/a", checkpoint_type="record-offset", data_classification="synthetic",
        license="project fixture", integration_status="fixture-only", mode="offline-snapshot")
    upsert_sql = UPSERT_SQL

    def __init__(self, path: Path | None = None):
        self.path = path or ROOT / "fixtures/synthetic/osv_advisories.json"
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
                "uri": "file://fixtures/synthetic/osv_advisories.json", "classification": "synthetic",
                "license": d["license"]}

    def discover_schema(self) -> dict[str, Any]:
        return {"required": ["id"], "optional": ["modified", "summary", "details", "severity", "affected", "withdrawn"]}

    def fetch(self, cursor: str | None, limit: int) -> tuple[list[dict[str, Any]], str | None]:
        items = self.doc()["vulns"]
        start = int(cursor or 0)
        return items[start:start + limit], (str(start + limit) if start + limit < len(items) else None)

    def normalize(self, record: dict[str, Any]) -> dict[str, Any]:
        return normalize_osv(record, synthetic=True)

    def health(self) -> dict[str, Any]:
        return {"mode": "offline-snapshot", "reachable": None}


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _records(raw: bytes, where: str) -> Iterator[Any]:
    try:
        doc = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        raise OsvFileError(f"{where} is not valid JSON") from None
    if isinstance(doc, dict) and isinstance(doc.get("vulns"), list):
        yield from doc["vulns"]
    elif isinstance(doc, list):
        yield from doc
    elif isinstance(doc, dict) and "id" in doc:
        yield doc
    else:
        raise OsvFileError(f"{where} is neither an OSV record, a list of records nor a 'vulns' document")


def _read_file(path: Path) -> Iterator[Any]:
    if path.suffix == ".zip":
        try:
            with zipfile.ZipFile(path) as z:
                for info in z.infolist():
                    if info.is_dir() or not info.filename.endswith(".json"):
                        continue
                    if info.file_size > MAX_MEMBER_BYTES:
                        raise OsvFileError("an archive member exceeds the size limit")
                    yield from _records(z.read(info), "an archive member")  # read in memory, never extracted
        except zipfile.BadZipFile:
            raise OsvFileError("not a readable zip archive") from None
    else:
        if path.stat().st_size > MAX_MEMBER_BYTES:
            raise OsvFileError("the file exceeds the size limit")
        yield from _records(path.read_bytes(), "the file")


def _sources(path: Path) -> list[Path]:
    if path.is_dir():
        return sorted(p for p in path.iterdir() if p.is_file() and p.suffix in (".json", ".zip"))
    return [path]


def import_path(conn: Connection, path: Path, force: bool = False, batch: int = 1000) -> dict[str, Any]:
    """Load one file, archive or directory inside the caller's transaction, as one dataset keyed by
    its SHA-256 (for a directory: of its files' names and hashes). Raises OsvFileError, and loads
    nothing because the caller rolls back, when any part of it is unusable."""
    started = time.monotonic()
    files = _sources(path)
    if not files:
        raise OsvFileError("no .json or .zip files found")
    digest = _file_sha256(path) if not path.is_dir() else hashlib.sha256(
        "\n".join(f"{f.name}:{_file_sha256(f)}" for f in files).encode()).hexdigest()
    report: dict[str, Any] = {"file": path.name, "sha256": digest}
    existing = one(conn, "SELECT id FROM reference_datasets WHERE source_id = 'osv' AND sha256 = :h", h=digest)
    if existing and not force:
        return {**report, "status": "unchanged", "dataset_id": str(existing["id"]), "records": 0, "upserted": 0,
                "rejected": {}}
    ds_id = str(existing["id"]) if existing else str(scalar(conn, """INSERT INTO reference_datasets
          (source_id, dataset_version, classification, uri, retrieved_at, source_modified_at, parser_version,
           sha256, license, record_count)
        VALUES ('osv', :v, 'public', :u, :ra, NULL, :pv, :h, :l, 0) RETURNING id""",
        v=f"offline-file:{digest[:12]}", u=f"file:{path.name}", ra=datetime.fromtimestamp(path.stat().st_mtime, UTC),
        pv=PARSER_VERSION, h=digest, l="Per record and per OSV source database; check each source's terms."))
    rejected: Counter[str] = Counter()
    records = upserted = 0
    pending: list[dict[str, Any]] = []
    for f in files:
        for item in _read_file(f):
            try:
                rec = normalize_osv(item, synthetic=False)
            except RecordRejected as e:
                rejected[str(e)] += 1
                continue
            records += 1
            pending.append({**rec, "affected": jdump(rec["affected"]), "dataset_id": ds_id, "record_hash": sha256_json(rec)})
            if len(pending) >= batch:
                upserted += execute_many(conn, UPSERT_SQL, pending)
                pending.clear()
    upserted += execute_many(conn, UPSERT_SQL, pending)
    execute(conn, "UPDATE reference_datasets SET record_count = :n WHERE id = :id", n=records, id=ds_id)
    return {**report, "status": "reapplied" if existing else "loaded", "dataset_id": ds_id, "records": records,
            "upserted": upserted, "rejected": dict(rejected), "seconds": round(time.monotonic() - started, 2)}
