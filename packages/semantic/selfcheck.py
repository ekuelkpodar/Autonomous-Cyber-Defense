"""Checks of the shipped ontology artefacts that need no database: structure, shapes, examples, competency questions."""
from __future__ import annotations

from typing import Any

import yaml
from rdflib import OWL, RDF, RDFS, SKOS, Graph, URIRef

from packages.semantic import registry
from packages.semantic.export import validate_graph

EXTERNAL_OK = ("http://www.w3.org/", "http://purl.org/dc/terms/")


def example_graph() -> Graph:
    return Graph().parse(registry.ROOT / "examples" / "valid.ttl", format="turtle")


def competency_questions() -> list[dict[str, Any]]:
    doc = yaml.safe_load((registry.ROOT / "competency_questions.yaml").read_text())
    return [{**q, "sparql": doc["prefixes"] + q["sparql"]} for q in doc["questions"]]


def invalid_cases() -> list[dict[str, Any]]:
    doc = yaml.safe_load((registry.ROOT / "examples" / "invalid_cases.yaml").read_text())
    return [{**c, "update": doc["prefixes"] + c["update"]} for c in doc["cases"]]


def answer(g: Graph, sparql: str) -> list[list[str]]:
    return [[str(v) for v in row] for row in g.query(sparql)]


def structure_problems() -> list[str]:
    """Terms without a label, comment, domain or range, and references to terms nobody defines."""
    g = registry.ontology_graph()
    defined = {s for t in (OWL.Class, OWL.ObjectProperty, OWL.DatatypeProperty) for s in g.subjects(RDF.type, t)}
    defined |= set(g.subjects(SKOS.inScheme, None)) | set(g.subjects(RDF.type, SKOS.ConceptScheme))
    problems = []
    for m in registry.catalog():
        d = registry.describe(m["id"])
        if not d["version"] or not d["version_iri"] or not d["title"]:
            problems.append(f"{m['id']}: ontology header lacks version, version IRI or title")
        for term in d["classes"] + d["properties"] + d["concepts"]:
            if not term["label"]:
                problems.append(f"{term['curie']}: no label")
        for term in d["classes"] + d["properties"]:
            if not term["comment"]:
                problems.append(f"{term['curie']}: no description")
        for p in d["properties"]:
            if not p["domain"] or not p["range"]:
                problems.append(f"{p['curie']}: no domain or range")
    for s, p, o in g.triples((None, None, None)):
        if p in (RDFS.domain, RDFS.range, RDFS.subClassOf, OWL.disjointWith, SKOS.inScheme) and isinstance(o, URIRef) \
                and str(o).startswith(registry.NS_BASE) and o not in defined:
            problems.append(f"{registry.curie(str(s))} refers to undefined {registry.curie(str(o))}")
    # Every property and class a shape names must exist.
    sh = registry.STANDARD_PREFIXES["sh"]
    for pred in ("path", "targetClass", "class"):
        for o in registry.shapes_graph().objects(None, URIRef(sh + pred)):
            if isinstance(o, URIRef) and str(o).startswith(registry.NS_BASE) and o not in defined:
                problems.append(f"a shape refers to undefined {registry.curie(str(o))}")
    return sorted(set(problems))


def run() -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    structure = structure_problems()
    checks.append({"check": "structure", "ok": not structure, "problems": structure})
    g = example_graph()
    rep = validate_graph(g)
    checks.append({"check": "valid example conforms", "ok": rep["conforms"] is True, "problems": rep["results"]})
    for c in invalid_cases():
        bad = Graph()
        for triple in g:
            bad.add(triple)
        bad.update(c["update"])
        changed = set(bad) != set(g)
        r = validate_graph(bad)
        hit = c["shape"] in r["by_shape"]
        checks.append({"check": f"invalid example {c['id']}", "ok": changed and r["conforms"] is False and hit,
                       "problems": [] if (changed and hit) else [f"expected a violation from {c['shape']}, got {sorted(r['by_shape'])}"
                                                                  + ("" if changed else " (the update changed nothing)")]})
    for q in competency_questions():
        got = answer(g, q["sparql"])
        checks.append({"check": f"competency question {q['id']}", "ok": got == q["expect"],
                       "problems": [] if got == q["expect"] else [f"expected {q['expect']}, got {got}"]})
    return {"ok": all(c["ok"] for c in checks), "checks": len(checks), "failed": [c for c in checks if not c["ok"]]}
