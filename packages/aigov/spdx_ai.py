"""Read the AI and dataset packages of an operator-supplied SPDX 3.0.1 JSON-LD document.

Pure: no fetch, no file access, nothing stored. The ``@context`` must be the published 3.0.1 context given by
name; it is compared as text and never retrieved, and no JSON-LD processing is done, so a document that renames
terms through its own context is not understood. Only elements of type ``ai_AIPackage`` and
``dataset_DatasetPackage`` are read, and from each only an allow-list: name, package version, the supplier's name,
the stated SHA-256, the declared licence expression, and which listed packages a ``trainedOn``, ``testedOn`` or
``dependsOn`` relationship points to. Every free-text and assessment field of the AI and Dataset profiles
(training information, limitations, metrics, hyperparameters, the safety risk assessment and the rest) is not
read and is reported as such.

Type names, property names and enumeration values were read from the publisher's JSON schema and context for
3.0.1 on the date in ``NAMES_READ``. This is a reader of those few fields, not a validator: a document it accepts
may still not conform to the specification, and the fields the AI profile makes mandatory are only reported when
missing. What comes out is what the document states. No model or dataset is held, opened or run, so no hash is
verified.
"""
import re
from typing import Any

from packages.connectors.sbom import SbomError

READER_VERSION = "spdx3-ai-reader-1.0"
SPEC_VERSION = "3.0.1"
CONTEXT = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"
NAMES_SOURCE = "https://spdx.org/schema/3.0.1/spdx-json-schema.json"
NAMES_READ = "2026-12-20"
KINDS = {"ai_AIPackage": "model", "dataset_DatasetPackage": "dataset"}
LINKS = ("trainedOn", "testedOn", "dependsOn")
PROFILE_MANDATORY = ("software_downloadLocation", "software_primaryPurpose", "releaseTime", "suppliedBy")
MAX_ELEMENTS = 20000
MAX_AI_PACKAGES = 500
NOT_READ = ("ai_autonomyType", "ai_domain", "ai_energyConsumption", "ai_hyperparameter", "ai_informationAboutApplication",
            "ai_informationAboutTraining", "ai_limitation", "ai_metric", "ai_metricDecisionThreshold", "ai_modelDataPreprocessing",
            "ai_modelExplainability", "ai_safetyRiskAssessment", "ai_standardCompliance", "ai_typeOfModel",
            "ai_useSensitivePersonalInformation", "dataset_* (every Dataset profile property)", "description", "comment", "summary",
            "externalRef", "externalIdentifier", "extension", "software_downloadLocation (presence only)",
            "hasConcludedLicense relationships")
_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}$")
_SHA = re.compile(r"^[0-9a-f]{64}$")


def _str(raw: dict[str, Any], key: str, limit: int) -> str | None:
    v = raw.get(key)
    if v is None:
        return None
    if not isinstance(v, str) or len(v) > limit:
        raise ValueError(f"{key} must be text of at most {limit} characters")
    return v.strip() or None


def _sha256(raw: Any) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, list):
        raise ValueError("verifiedUsing must be a list")
    found = set()
    for h in raw:
        if not isinstance(h, dict):
            raise ValueError("an integrity method must be an object")
        if h.get("type") == "Hash" and h.get("algorithm") == "sha256":
            value = h.get("hashValue")
            if not isinstance(value, str) or not _SHA.match(value.lower()):
                raise ValueError("the sha256 value is not 64 hexadecimal characters")
            found.add(value.lower())
    if len(found) > 1:
        raise ValueError("two different sha256 values for one package")
    return next(iter(found), None)


def _supplier(raw: Any, by_id: dict[str, dict[str, Any]]) -> str | None:
    """``suppliedBy`` is an agent: written in place, or the spdxId of one listed in the document."""
    agent = by_id.get(raw) if isinstance(raw, str) else raw
    if agent is None:
        return None
    if not isinstance(agent, dict):
        raise ValueError("suppliedBy must be an agent or the identifier of one")
    return _str(agent, "name", 300)


def read(doc: Any) -> dict[str, Any]:
    """Return {"components", "rejected", "ignored_not_ai", ...}. ``components`` are in the shape of ``ComponentIn``.
    Every element of ``@graph`` is accounted for: read as a package, rejected with a reason, or counted as not an AI or dataset package."""
    if not isinstance(doc, dict) or doc.get("@context") != CONTEXT:
        raise SbomError(f"not an SPDX {SPEC_VERSION} JSON-LD document ('@context' must be exactly '{CONTEXT}')")
    graph = doc.get("@graph")
    if not isinstance(graph, list):
        raise SbomError("'@graph' must be a list of elements")
    if len(graph) > MAX_ELEMENTS:
        raise SbomError(f"more than {MAX_ELEMENTS} elements")
    elements = [e for e in graph if isinstance(e, dict)]
    by_id = {e["spdxId"]: e for e in elements if isinstance(e.get("spdxId"), str)}
    packages = [e for e in elements if e.get("type") in KINDS]
    if len(packages) > MAX_AI_PACKAGES:
        raise SbomError(f"more than {MAX_AI_PACKAGES} AI and dataset packages")
    accepted: dict[str, dict[str, Any]] = {}          # by spdxId
    keys: set[tuple[str, str]] = set()
    rejected: list[dict[str, Any]] = []
    missing: list[dict[str, Any]] = []
    for raw in packages:
        label = raw.get("spdxId") if isinstance(raw.get("spdxId"), str) else raw.get("name")
        try:
            name, version, spdx_id = _str(raw, "name", 300), _str(raw, "software_packageVersion", 50), _str(raw, "spdxId", 300)
            if not spdx_id:
                raise ValueError("package has no spdxId")
            if not name:
                raise ValueError("package has no name")
            if not version:
                raise ValueError("package has no software_packageVersion; an approval is pinned to a version, so one is needed")
            external_id = spdx_id if _REF.match(spdx_id) else name
            if not _REF.match(external_id):
                raise ValueError("neither spdxId nor name is usable as an identifier (letters, digits and . _ : / - only)")
            c = {"external_id": external_id, "comp_version": version, "kind": KINDS[raw["type"]], "name": name,
                 "supplier": _supplier(raw.get("suppliedBy"), by_id), "digest_sha256": _sha256(raw.get("verifiedUsing")),
                 "license": None, "training_provenance": None, "evaluated_at": None, "depends_on": [], "used_by_agents": [],
                 "sbom_bom_ref": spdx_id}
            if spdx_id in accepted or (external_id, version) in keys:
                raise ValueError("listed twice with the same identifier and version")
        except ValueError as e:
            rejected.append({"component": str(label)[:200] if label is not None else None, "reason": str(e)})
            continue
        accepted[spdx_id] = c
        keys.add((external_id, version))
        absent = [f for f in PROFILE_MANDATORY if raw.get(f) is None] if raw["type"] == "ai_AIPackage" else []
        if absent:
            missing.append({"component": external_id, "fields": absent})
    unresolved: list[dict[str, str]] = []
    licences: dict[str, set[str]] = {}
    for rel in (e for e in elements if e.get("type") == "Relationship"):
        source, kind, targets = rel.get("from"), rel.get("relationshipType"), rel.get("to")
        if source not in accepted or not isinstance(targets, list):
            continue
        for target in (t for t in targets if isinstance(t, str)):
            if kind in LINKS:
                if target in accepted and target != source:
                    accepted[source]["depends_on"].append(accepted[target]["external_id"])
                else:
                    unresolved.append({"component": accepted[source]["external_id"], "relationship": kind, "ref": target[:200]})
            elif kind == "hasDeclaredLicense":
                lic = by_id.get(target, {})
                expr = lic.get("simplelicensing_licenseExpression")
                if lic.get("type") == "simplelicensing_LicenseExpression" and isinstance(expr, str) and 0 < len(expr.strip()) <= 100:
                    licences.setdefault(source, set()).add(expr.strip())
    several: list[str] = []
    for spdx_id, c in accepted.items():
        c["depends_on"] = sorted(set(c["depends_on"]))[:100]
        found = licences.get(spdx_id, set())
        if len(found) == 1:
            c["license"] = next(iter(found))
        elif found:
            several.append(c["external_id"])       # two declared expressions: neither is chosen
    return {"reader_version": READER_VERSION, "spec_version": SPEC_VERSION, "names_source": NAMES_SOURCE, "names_read_on": NAMES_READ,
            "components": list(accepted.values()), "rejected": rejected, "ignored_not_ai": len(graph) - len(packages),
            "links_not_resolved": unresolved, "more_than_one_declared_licence": sorted(several),
            "profile_fields_missing": missing, "fields_not_read": list(NOT_READ), "digest_basis": "declared", "validated": None,
            "note": "These are the document's statements. The document was not validated against the SPDX schema, so "
                    "'validated' is empty, not a pass. No model or dataset is held, opened or run, so no hash is verified. "
                    "Training information, limitations, metrics and the safety risk assessment are not read."}
