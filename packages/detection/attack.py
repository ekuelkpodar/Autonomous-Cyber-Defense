"""ATT&CK technique context for alerts, and the D3FEND countermeasures published for a technique.

Two different kinds of statement meet here and are kept apart in every response:
- rule -> technique is a mapping written by the rule's author (what the pattern resembles);
- technique -> countermeasure is D3FEND's published relationship through a shared digital artifact.
Neither says an attack happened, or that a countermeasure is in place or would have been enough.
"""
from typing import Any

from sqlalchemy import Connection

from packages.core.db import one, rows
from packages.detection.rules import RULES

DISCLAIMER = ("Technique mappings come from the detection rule's author and describe what the pattern "
              "resembles. Countermeasures are D3FEND's published relationships; they are not a statement that "
              "a countermeasure is deployed, missing or sufficient.")
RULE_TECHNIQUES: dict[str, tuple[str, ...]] = {r.id: r.techniques for r in RULES}
RULE_TECHNIQUE_NOTES: dict[str, str] = {r.id: r.technique_note for r in RULES}
# The mappings are not part of a rule's version: this changes whenever one of them does.
MAPPING_VERSION = "2"


def countermeasures(conn: Connection, attack_id: str) -> list[dict[str, Any]]:
    """One row per countermeasure, with the artifacts through which D3FEND relates it to the technique."""
    return rows(conn, """
        SELECT c.external_id, c.label, c.tactic, c.iri,
               json_agg(DISTINCT jsonb_build_object('defensive_relation', tc.defensive_relation,
                        'defensive_artifact', tc.defensive_artifact, 'offensive_relation', tc.offensive_relation,
                        'offensive_artifact', tc.offensive_artifact)) AS via
        FROM technique_countermeasures tc JOIN countermeasures c ON c.id = tc.countermeasure_id
        WHERE tc.attack_id = :a GROUP BY c.id ORDER BY c.tactic, c.label""", a=attack_id)


def technique(conn: Connection, attack_id: str, with_countermeasures: bool = True) -> dict[str, Any] | None:
    t = one(conn, """SELECT t.external_id, t.name, t.tactics, t.platforms, t.is_subtechnique, t.parent_external_id,
                            t.url, t.attack_version, t.source_modified_at, d.source_id, d.retrieved_at
                     FROM techniques t LEFT JOIN reference_datasets d ON d.id = t.dataset_id
                     WHERE t.external_id = :a""", a=attack_id)
    if t and with_countermeasures:
        t["countermeasures"] = countermeasures(conn, attack_id)
    return t


def for_rule(conn: Connection, rule_id: str, rule_version: str) -> list[dict[str, Any]]:
    out = []
    for attack_id in RULE_TECHNIQUES.get(rule_id, ()):
        t = technique(conn, attack_id)
        # A mapped technique whose reference record is not loaded is still shown, and marked as such.
        out.append({**(t or {"external_id": attack_id, "name": None, "countermeasures": []}), "loaded": t is not None,
                    "mapping_basis": f"rule author mapping {MAPPING_VERSION}, {rule_id}@{rule_version}",
                    "mapping_note": RULE_TECHNIQUE_NOTES.get(rule_id, "")})
    return out
