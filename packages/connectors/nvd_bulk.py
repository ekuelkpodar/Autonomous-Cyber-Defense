"""Offline bulk import of NVD CVE files (API 2.0 JSON, as in the yearly ``nvdcve-2.0-YYYY.json.gz``
feeds or saved API responses). Operator-run, never from a request: it reads local files only and
writes only the shared public reference tables.

Files are streamed record by record, so memory use does not grow with file size. Each file is one
transaction and one ``reference_datasets`` row keyed by the file's SHA-256, which makes a re-run a
no-op. A record never replaces a newer copy of the same CVE (``source_modified_at`` guard in the
NVD upsert), so files can be loaded in any order.
"""
import gzip
import hashlib
import json
import re
import time
from collections import Counter
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

from sqlalchemy import Connection

from packages.connectors.base import RecordRejected, RecordWithdrawn
from packages.connectors.feeds import NVD_NOTICE, PARSER_VERSION, NvdConnector, _ts, retract_nvd
from packages.core import storable
from packages.core.db import execute, execute_many, jdump, one, scalar
from packages.core.hashing import sha256_json

_ARRAY = re.compile(r'"vulnerabilities"\s*:\s*\[')
_SKIP = re.compile(r"[\s,]*")
MAX_HEADER_CHARS = 1 << 16
MAX_RECORD_CHARS = 32 << 20


class NvdFileError(ValueError):
    """The file is not a usable NVD CVE 2.0 document. Nothing from it is loaded."""


def _open(path: Path) -> IO[str]:
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8")
    return path.open("r", encoding="utf-8")


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def stream_records(f: IO[str], chunk: int = 1 << 20) -> Iterator[dict[str, Any]]:
    """Yield the document header first (as ``{"_header": {...}}``), then each element of its
    ``vulnerabilities`` array, without holding the whole document in memory."""
    buf = f.read(max(chunk, MAX_HEADER_CHARS))
    m = _ARRAY.search(buf[:MAX_HEADER_CHARS])
    if not m:
        raise NvdFileError("no 'vulnerabilities' array near the start of the document")
    try:
        header = json.loads(buf[:m.start()].rstrip().rstrip(",") + "}") if buf[:m.start()].strip() != "{" else {}
    except ValueError:
        raise NvdFileError("document header is not valid JSON") from None
    if not isinstance(header, dict) or header.get("format", "NVD_CVE") != "NVD_CVE":
        raise NvdFileError("document is not in NVD_CVE format")
    if not str(header.get("version", "2.0")).startswith("2."):
        raise NvdFileError(f"unsupported NVD format version {str(header.get('version'))[:20]!r}; only 2.x is read")
    yield {"_header": header}
    dec = json.JSONDecoder()
    pos = m.end()
    while True:
        pos = _SKIP.match(buf, pos).end()  # type: ignore[union-attr]
        if pos < len(buf):
            if buf[pos] == "]":
                return
            try:
                obj, end = dec.raw_decode(buf, pos)
            except ValueError:
                obj, end = None, pos
            if end > pos and end < len(buf):   # a value that ends exactly at the buffer edge may be cut short
                yield obj
                pos = end
                if pos > chunk:
                    buf, pos = buf[pos:], 0
                continue
        more = f.read(chunk)
        if not more:
            raise NvdFileError("document is truncated or malformed")
        if len(buf) - pos > MAX_RECORD_CHARS:
            raise NvdFileError("a record exceeds the size limit; the document is probably malformed")
        buf, pos = buf[pos:] + more, 0


def import_file(conn: Connection, path: Path, force: bool = False, batch: int = 1000,
                chunk: int = 1 << 20) -> dict[str, Any]:
    """Load one file inside the caller's transaction. Returns a report; raises NvdFileError (and
    loads nothing, because the caller rolls back) when the file is unusable."""
    started = time.monotonic()
    digest = file_sha256(path)
    report: dict[str, Any] = {"file": path.name, "sha256": digest}
    existing = one(conn, "SELECT id FROM reference_datasets WHERE source_id = 'nvd-cve' AND sha256 = :h", h=digest)
    if existing and not force:
        return {**report, "status": "unchanged", "dataset_id": str(existing["id"]), "records": 0, "upserted": 0,
                "rejected": {}}
    connector = NvdConnector(raw=b"{}")
    rejected: Counter[str] = Counter()
    retracted = 0
    records = upserted = 0
    ds_id: str | None = str(existing["id"]) if existing else None
    pending: list[dict[str, Any]] = []

    def flush() -> None:
        nonlocal upserted
        upserted += execute_many(conn, NvdConnector.upsert_sql, pending)
        pending.clear()

    with _open(path) as f:
        for item in stream_records(f, chunk):
            if "_header" in item and ds_id is None:
                header = item["_header"]
                ds_id = str(scalar(conn, """INSERT INTO reference_datasets (source_id, dataset_version, classification,
                      uri, retrieved_at, source_modified_at, parser_version, sha256, license, record_count)
                    VALUES ('nvd-cve', :v, 'public', :u, :ra, :sm, :pv, :h, :l, 0) RETURNING id""",
                    v=f"offline-file:{header.get('timestamp') or 'unknown'}", u=f"file:{path.name}",
                    ra=datetime.fromtimestamp(path.stat().st_mtime, UTC), sm=_ts(header.get("timestamp")),
                    pv=PARSER_VERSION, h=digest, l="NVD data is public domain per NIST; re-verify. " + NVD_NOTICE))
                continue
            if "_header" in item:
                continue
            try:
                rec = connector.normalize(item)
                affected = jdump(rec["affected"])
                if "\x00" in (rec["description"] or "") or "\\u0000" in affected:
                    raise RecordRejected("record contains a NUL character")
                if storable.problem(rec):
                    raise RecordRejected("record contains text or a number that cannot be stored")
            except RecordRejected as e:
                if isinstance(e, RecordWithdrawn):
                    retracted += retract_nvd(conn, e)
                rejected[str(e)] += 1
                continue
            records += 1
            pending.append({**rec, "affected": affected, "dataset_id": ds_id, "record_hash": sha256_json(rec)})
            if len(pending) >= batch:
                flush()
    flush()
    execute(conn, "UPDATE reference_datasets SET record_count = :n WHERE id = :id", n=records, id=ds_id)
    return {**report, "status": "reapplied" if existing else "loaded", "dataset_id": ds_id, "records": records,
            "upserted": upserted, "rejected": dict(rejected), "retracted": retracted, "seconds": round(time.monotonic() - started, 2)}
