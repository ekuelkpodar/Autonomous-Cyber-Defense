"""MITRE ATT&CK (STIX attack-pattern objects) and MITRE D3FEND (technique-to-countermeasure mappings).

Both load a bundled public subset with recorded provenance. There is no live mode. The data is
descriptive reference material about adversary behaviour and defences; nothing here executes,
simulates or recommends an attack.
"""
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

from packages.connectors.base import ConnectorSpec, RecordRejected
from packages.core.db import jdump

ROOT = Path(__file__).resolve().parents[2]
ATTACK_ID = re.compile(r"^T\d{4}(\.\d{3})?$")
D3FEND_ID = re.compile(r"^D3A?-[A-Z0-9-]{1,30}$")


def _when(value: Any, what: str) -> datetime | None:
    """A timestamp of the file, or a refusal: a value of another type is a malformed file, not a crash."""
    if value is None or value == "":
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError, TypeError):
        raise RecordRejected(f"malformed {what}") from None


def _listed(value: Any, what: str) -> list[Any]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise RecordRejected(f"'{what}' must be a list")
    return value


class _Snapshot:
    directory: Path
    list_key: str

    def __init__(self, snapshot_dir: Path | None = None, raw: bytes | None = None):
        self.dir = snapshot_dir or self.directory
        self.meta = json.loads((self.dir / "SNAPSHOT.json").read_text())
        self._raw = raw
        self._doc: dict[str, Any] | None = None
        self.retrieved_at = datetime.fromisoformat(self.meta["retrieved_at"].replace("Z", "+00:00"))

    def load(self) -> bytes:
        if self._raw is None:
            self._raw = (self.dir / self.meta["file"]).read_bytes()
        return self._raw

    def doc(self) -> dict[str, Any]:
        if self._doc is None:
            parsed = json.loads(self.load())
            if not isinstance(parsed, dict) or not isinstance(parsed.get(self.list_key), list):
                raise RecordRejected(f"document has no '{self.list_key}' list")
            self._doc = parsed
        return self._doc

    def fetch(self, cursor: str | None, limit: int) -> tuple[list[Any], str | None]:
        items = self.doc()[self.list_key]
        start = int(cursor or 0)
        return items[start:start + limit], str(start + limit) if start + limit < len(items) else None

    def health(self) -> dict[str, Any]:
        return {"mode": "offline-snapshot", "reachable": None}


class AttackConnector(_Snapshot):
    """Enterprise ATT&CK techniques from a bundled STIX subset."""
    directory = ROOT / "fixtures/public/attack"
    list_key = "objects"
    spec = ConnectorSpec(
        source_id="mitre-attack", version="1.0", title="MITRE ATT&CK Enterprise techniques (bundled subset)",
        tenant_scope="shared-public", supported_event_classes=(), required_permissions=(),
        rate_limit="n/a", checkpoint_type="record-offset", data_classification="public",
        license="MITRE ATT&CK Terms of Use at retrieval; re-verify. (c) The MITRE Corporation",
        integration_status="fixture-only", mode="offline-snapshot")
    upsert_sql = """
INSERT INTO techniques (external_id, stix_id, name, tactics, platforms, is_subtechnique, parent_external_id, url,
   attack_version, source_modified_at, dataset_id, record_hash)
VALUES (:external_id, :stix_id, :name, CAST(:tactics AS jsonb), CAST(:platforms AS jsonb), :is_subtechnique,
   :parent_external_id, :url, :attack_version, :source_modified_at, :dataset_id, :record_hash)
ON CONFLICT (external_id) DO UPDATE SET stix_id = EXCLUDED.stix_id, name = EXCLUDED.name, tactics = EXCLUDED.tactics,
   platforms = EXCLUDED.platforms, is_subtechnique = EXCLUDED.is_subtechnique,
   parent_external_id = EXCLUDED.parent_external_id, url = EXCLUDED.url, attack_version = EXCLUDED.attack_version,
   source_modified_at = EXCLUDED.source_modified_at, dataset_id = EXCLUDED.dataset_id,
   record_hash = EXCLUDED.record_hash, updated_at = now()
WHERE techniques.record_hash IS DISTINCT FROM EXCLUDED.record_hash
"""

    def _collection(self) -> dict[str, Any]:
        coll = self.doc().get("collection") or {}
        if not isinstance(coll, dict):
            raise RecordRejected("'collection' must be an object")
        return coll

    def dataset_meta(self) -> dict[str, Any]:
        coll = self._collection()
        return {"dataset_version": str(coll.get("x_mitre_version") or "unknown")[:100],
                "source_modified_at": _when(coll.get("modified"), "collection timestamp"),
                "uri": f"file://fixtures/public/attack (from {self.meta['source_url']})",
                "classification": "public", "license": self.spec.license}

    def discover_schema(self) -> dict[str, Any]:
        return {"required": ["type=attack-pattern", "id", "name", "external_references[mitre-attack]"],
                "optional": ["kill_chain_phases", "x_mitre_platforms", "x_mitre_is_subtechnique", "modified"]}

    def normalize(self, record: Any) -> dict[str, Any]:
        if not isinstance(record, dict) or record.get("type") != "attack-pattern":
            raise RecordRejected("not a STIX attack-pattern object")
        if record.get("revoked") or record.get("x_mitre_deprecated"):
            raise RecordRejected("technique is revoked or deprecated")
        ref = next((r for r in _listed(record.get("external_references"), "external_references")
                    if isinstance(r, dict) and r.get("source_name") == "mitre-attack"), None)
        ext = str((ref or {}).get("external_id", ""))
        if not ATTACK_ID.match(ext) or not isinstance(record.get("name"), str) or not record.get("id"):
            raise RecordRejected("missing or malformed ATT&CK id, STIX id or name")
        url = ref.get("url") if ref else None
        if url is not None and not str(url).startswith("https://attack.mitre.org/"):
            raise RecordRejected("reference URL is not on attack.mitre.org")
        tactics = sorted(p["phase_name"] for p in _listed(record.get("kill_chain_phases"), "kill_chain_phases")
                         if isinstance(p, dict) and p.get("kill_chain_name") == "mitre-attack" and isinstance(p.get("phase_name"), str)
                         and p["phase_name"])
        modified_at = _when(record.get("modified"), "modified timestamp")
        platforms = _listed(record.get("x_mitre_platforms"), "x_mitre_platforms")
        if any(not isinstance(v, str) for v in platforms):
            raise RecordRejected("'x_mitre_platforms' must be a list of names")
        return {"external_id": ext, "stix_id": str(record["id"])[:200], "name": record["name"][:300],
                "tactics": jdump(tactics), "platforms": jdump(sorted(platforms)),
                "is_subtechnique": "." in ext, "parent_external_id": ext.split(".")[0] if "." in ext else None,
                "url": url, "attack_version": str(self._collection().get("x_mitre_version") or "")[:100],
                "source_modified_at": modified_at}


class D3fendConnector(_Snapshot):
    """D3FEND countermeasures related to ATT&CK techniques, from a bundled derived subset."""
    directory = ROOT / "fixtures/public/d3fend"
    list_key = "mappings"
    spec = ConnectorSpec(
        source_id="mitre-d3fend", version="1.0", title="MITRE D3FEND countermeasure mappings (bundled subset)",
        tenant_scope="shared-public", supported_event_classes=(), required_permissions=(),
        rate_limit="n/a", checkpoint_type="record-offset", data_classification="public",
        license="D3FEND terms at d3fend.mitre.org at retrieval (not independently verified); re-verify. "
                "(c) The MITRE Corporation",
        integration_status="fixture-only", mode="offline-snapshot")
    upsert_sql = """
WITH cm AS (
  INSERT INTO countermeasures (external_id, label, tactic, iri, dataset_id)
  VALUES (:d3fend_id, :d3fend_label, :d3fend_tactic, :d3fend_iri, :dataset_id)
  ON CONFLICT (external_id) DO UPDATE SET label = EXCLUDED.label, tactic = EXCLUDED.tactic, iri = EXCLUDED.iri,
     dataset_id = EXCLUDED.dataset_id, updated_at = now()
  RETURNING id)
INSERT INTO technique_countermeasures (attack_id, countermeasure_id, defensive_relation, defensive_artifact,
   offensive_relation, offensive_artifact, dataset_id)
SELECT :attack_id, cm.id, :defensive_relation, :defensive_artifact, :offensive_relation, :offensive_artifact,
       :dataset_id FROM cm
ON CONFLICT DO NOTHING
"""

    def dataset_meta(self) -> dict[str, Any]:
        d = self.doc()
        return {"dataset_version": str(d.get("d3fend_version") or "unknown")[:100],
                "source_modified_at": _when(d.get("release_date"), "release date"),
                "uri": f"file://fixtures/public/d3fend (from {self.meta['source_url']})",
                "classification": "public", "license": self.spec.license}

    def discover_schema(self) -> dict[str, Any]:
        return {"required": ["attack_id", "d3fend_id", "d3fend_label"],
                "optional": ["d3fend_tactic", "d3fend_iri", "defensive_relation", "defensive_artifact",
                             "offensive_relation", "offensive_artifact"]}

    def normalize(self, record: Any) -> dict[str, Any]:
        if not isinstance(record, dict):
            raise RecordRejected("mapping is not an object")
        if not ATTACK_ID.match(str(record.get("attack_id", ""))) or not D3FEND_ID.match(str(record.get("d3fend_id", ""))):
            raise RecordRejected("missing or malformed ATT&CK or D3FEND id")
        if not isinstance(record.get("d3fend_label"), str) or not record["d3fend_label"]:
            raise RecordRejected("missing countermeasure label")
        iri = record.get("d3fend_iri")
        if iri is not None and not str(iri).startswith("http://d3fend.mitre.org/ontologies/d3fend.owl#"):
            raise RecordRejected("countermeasure IRI is not in the D3FEND ontology namespace")
        text = lambda k: None if record.get(k) is None else str(record[k])[:200]  # noqa: E731
        return {"attack_id": record["attack_id"], "d3fend_id": record["d3fend_id"],
                "d3fend_label": record["d3fend_label"][:200], "d3fend_iri": iri, "d3fend_tactic": text("d3fend_tactic"),
                "defensive_relation": text("defensive_relation"), "defensive_artifact": text("defensive_artifact"),
                "offensive_relation": text("offensive_relation"), "offensive_artifact": text("offensive_artifact")}
