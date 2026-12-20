"""Read the machine-learning entries of an operator-supplied CycloneDX JSON document (an ML-BOM).

Pure: no fetch, no file access, nothing stored. Only components of type ``machine-learning-model`` and ``data``
are read, and from each only an allow-list of metadata: name, version, supplier name, the stated SHA-256, the
first licence identifier, the bom-ref, and which listed datasets a model card refers to. Everything else in a
model card (performance figures, considerations, free text, attachments) is not read and is reported as such.

What comes out is what the document states. A hash here is a statement by whoever wrote the document: no model
or dataset is held, opened or run, so nothing is verified.
"""
import re
from typing import Any

from packages.connectors.sbom import MAX_COMPONENTS, MAX_DEPTH, SPEC_VERSIONS, SbomError

READER_VERSION = "ml-bom-reader-1.0"
KINDS = {"machine-learning-model": "model", "data": "dataset"}
MAX_ML_COMPONENTS = 500
NOT_READ = ("modelCard.quantitativeAnalysis", "modelCard.considerations", "modelCard.properties",
            "modelCard.modelParameters.inputs", "modelCard.modelParameters.outputs", "data.contents", "data.governance",
            "description", "externalReferences", "evidence", "pedigree")
_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}$")
_SHA = re.compile(r"^[0-9a-f]{64}$")


def _walk(components: Any, depth: int = 0) -> list[Any]:
    if components is None:
        return []
    if not isinstance(components, list):
        raise SbomError("'components' must be a list")
    if depth > MAX_DEPTH:
        raise SbomError(f"components are nested deeper than {MAX_DEPTH} levels")
    out: list[Any] = []
    for c in components:
        out.append(c)
        if isinstance(c, dict):
            out += _walk(c.get("components"), depth + 1)
        if len(out) > MAX_COMPONENTS:
            raise SbomError(f"more than {MAX_COMPONENTS} components")
    return out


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
        raise ValueError("hashes must be a list")
    found = set()
    for h in raw:
        if not isinstance(h, dict) or not isinstance(h.get("content"), str):
            raise ValueError("a hash needs an algorithm and a value")
        if h.get("alg") == "SHA-256":
            value = h["content"].lower()
            if not _SHA.match(value):
                raise ValueError("the SHA-256 value is not 64 hexadecimal characters")
            found.add(value)
    if len(found) > 1:
        raise ValueError("two different SHA-256 values for one component")
    return next(iter(found), None)


def _license(raw: Any) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, list):
        raise ValueError("licenses must be a list")
    for entry in raw:
        lic = entry.get("license") if isinstance(entry, dict) else None
        if isinstance(lic, dict):
            for key in ("id", "name"):
                if isinstance(lic.get(key), str) and 0 < len(lic[key].strip()) <= 100:
                    return lic[key].strip()
    return None


def _dataset_refs(raw: dict[str, Any]) -> list[str]:
    card = raw.get("modelCard")
    if card is None:
        return []
    params = card.get("modelParameters") if isinstance(card, dict) else None
    if not isinstance(card, dict) or (params is not None and not isinstance(params, dict)):
        raise ValueError("modelCard is not in the expected form")
    datasets = (params or {}).get("datasets")
    if datasets is None:
        return []
    if not isinstance(datasets, list):
        raise ValueError("modelCard.modelParameters.datasets must be a list")
    return [d["ref"] for d in datasets if isinstance(d, dict) and isinstance(d.get("ref"), str)]


def read(doc: Any) -> dict[str, Any]:
    """Return {"components", "rejected", "ignored", ...}. ``components`` are in the shape of ``ComponentIn``.
    Every component of the document is accounted for: read, rejected with a reason, or ignored as not ML."""
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        raise SbomError("not a CycloneDX JSON document (bomFormat must be 'CycloneDX')")
    if doc.get("specVersion") not in SPEC_VERSIONS:
        raise SbomError(f"unsupported specVersion; supported: {', '.join(SPEC_VERSIONS)}")
    everything = _walk(doc.get("components"))
    ml = [c for c in everything if isinstance(c, dict) and c.get("type") in KINDS]
    if len(ml) > MAX_ML_COMPONENTS:
        raise SbomError(f"more than {MAX_ML_COMPONENTS} machine-learning components")
    accepted: dict[tuple[str, str], dict[str, Any]] = {}
    by_ref: dict[str, str] = {}
    wanted: dict[tuple[str, str], list[str]] = {}
    rejected: list[dict[str, Any]] = []
    for raw in ml:
        label = raw.get("bom-ref") if isinstance(raw.get("bom-ref"), str) else raw.get("name")
        try:
            name, version, bom_ref = _str(raw, "name", 300), _str(raw, "version", 50), _str(raw, "bom-ref", 300)
            if not name:
                raise ValueError("component has no name")
            if not version:
                raise ValueError("component has no version; an approval is pinned to a version, so one is needed")
            external_id = bom_ref or name
            if not _REF.match(external_id):
                raise ValueError("neither bom-ref nor name is usable as an identifier (letters, digits and . _ : / - only)")
            supplier = raw.get("supplier")
            if supplier is not None and not isinstance(supplier, dict):
                raise ValueError("supplier must be an object")
            c = {"external_id": external_id, "comp_version": version, "kind": KINDS[raw["type"]], "name": name,
                 "supplier": _str(supplier or {}, "name", 300), "digest_sha256": _sha256(raw.get("hashes")),
                 "license": _license(raw.get("licenses")), "training_provenance": None, "evaluated_at": None,
                 "depends_on": [], "used_by_agents": [], "sbom_bom_ref": bom_ref}
            refs = _dataset_refs(raw) if raw["type"] == "machine-learning-model" else []
            key = (external_id, version)
            if key in accepted:
                raise ValueError("listed twice with the same identifier and version")
        except ValueError as e:
            rejected.append({"component": str(label)[:200] if label is not None else None, "reason": str(e)})
            continue
        accepted[key] = c
        wanted[key] = refs
        if bom_ref:
            by_ref[bom_ref] = external_id
    unresolved: list[dict[str, str]] = []
    for key, refs in wanted.items():
        for ref in refs:
            if ref in by_ref and by_ref[ref] != key[0]:
                accepted[key]["depends_on"].append(by_ref[ref])
            else:
                unresolved.append({"component": key[0], "ref": ref[:200]})
        accepted[key]["depends_on"] = sorted(set(accepted[key]["depends_on"]))
    return {"reader_version": READER_VERSION, "spec_version": doc["specVersion"],
            "components": list(accepted.values()), "rejected": rejected, "ignored_not_ml": len(everything) - len(ml),
            "dataset_refs_not_resolved": unresolved, "fields_not_read": list(NOT_READ),
            "digest_basis": "declared",
            "note": "These are the document's statements. No model or dataset is held, opened or run, so no hash is verified. "
                    "Training provenance and evaluation dates are not taken from a model card; record them separately."}
