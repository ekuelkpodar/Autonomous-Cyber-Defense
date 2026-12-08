"""The ontology modules shipped in ``ontologies/``: what they define, in which version, with which digest."""
from __future__ import annotations

import hashlib
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from rdflib import OWL, RDF, RDFS, SKOS, Graph, URIRef
from rdflib.namespace import DCTERMS

ROOT = Path(__file__).resolve().parents[2] / "ontologies"
NS_BASE = "urn:acip:ont:"
STANDARD_PREFIXES = {"rdf": str(RDF), "rdfs": str(RDFS), "owl": str(OWL), "skos": str(SKOS), "dcterms": str(DCTERMS),
                     "xsd": "http://www.w3.org/2001/XMLSchema#", "prov": "http://www.w3.org/ns/prov#",
                     "sh": "http://www.w3.org/ns/shacl#"}


@lru_cache
def catalog() -> list[dict[str, Any]]:
    return yaml.safe_load((ROOT / "catalog.yaml").read_text())["modules"]


@lru_cache
def prefixes() -> dict[str, str]:
    return {m["prefix"]: m["namespace"] for m in catalog()}


@lru_cache
def module_graph(module_id: str) -> Graph:
    m = next(x for x in catalog() if x["id"] == module_id)
    return Graph().parse(ROOT / m["file"], format="turtle")


@lru_cache
def ontology_graph() -> Graph:
    """Every module in one graph."""
    g = Graph()
    for m in catalog():
        g += module_graph(m["id"])
    return g


@lru_cache
def shapes_graph() -> Graph:
    g = Graph()
    for m in catalog():
        g.parse(ROOT / m["shapes"], format="turtle")
    return g


def curie(iri: str) -> str:
    for p, ns in {**prefixes(), **STANDARD_PREFIXES, "shp": NS_BASE + "shapes#"}.items():
        if iri.startswith(ns):
            return f"{p}:{iri[len(ns):]}"
    return iri


def _text(g: Graph, s: URIRef, p: URIRef) -> str | None:
    v = g.value(s, p)
    return str(v) if v is not None else None


def _term(g: Graph, s: URIRef) -> dict[str, Any]:
    return {"iri": str(s), "curie": curie(str(s)), "label": _text(g, s, RDFS.label) or _text(g, s, SKOS.prefLabel),
            "comment": _text(g, s, RDFS.comment) or _text(g, s, SKOS.definition)}


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@lru_cache
def describe(module_id: str) -> dict[str, Any] | None:
    """Classes, properties and controlled vocabularies of one module, sorted, for the API and the console."""
    m = next((x for x in catalog() if x["id"] == module_id), None)
    if m is None:
        return None
    g = module_graph(module_id)
    ns = m["namespace"]
    onto = next(iter(g.subjects(RDF.type, OWL.Ontology)))
    mine = lambda s: isinstance(s, URIRef) and str(s).startswith(ns)  # noqa: E731
    classes = []
    for c in sorted(filter(mine, g.subjects(RDF.type, OWL.Class))):
        classes.append({**_term(g, c), "subclass_of": sorted(curie(str(o)) for o in g.objects(c, RDFS.subClassOf))})
    props = []
    for kind, typ in (("object", OWL.ObjectProperty), ("data", OWL.DatatypeProperty)):
        for p in sorted(filter(mine, g.subjects(RDF.type, typ))):
            props.append({**_term(g, p), "kind": kind,
                          "domain": [curie(str(o)) for o in sorted(g.objects(p, RDFS.domain))],
                          "range": [curie(str(o)) for o in sorted(g.objects(p, RDFS.range))],
                          "functional": (p, RDF.type, OWL.FunctionalProperty) in g})
    concepts = []
    for s in sorted(filter(mine, g.subjects(SKOS.inScheme, None))):
        concepts.append({**_term(g, s), "scheme": curie(str(g.value(s, SKOS.inScheme)))})
    shapes = Graph().parse(ROOT / m["shapes"], format="turtle")
    sh_node = URIRef(STANDARD_PREFIXES["sh"] + "NodeShape")
    return {"id": m["id"], "prefix": m["prefix"], "namespace": ns, "iri": str(onto), "status": m["status"],
            "version": _text(g, onto, OWL.versionInfo), "version_iri": _text(g, onto, OWL.versionIRI),
            "title": _text(g, onto, DCTERMS.title), "description": _text(g, onto, DCTERMS.description),
            "source": _text(g, onto, DCTERMS.source),
            "imports": sorted(str(o) for o in g.objects(onto, OWL.imports)),
            "file": m["file"], "sha256": _sha256(ROOT / m["file"]),
            "shapes_file": m["shapes"], "shapes_sha256": _sha256(ROOT / m["shapes"]),
            "shapes": sorted(curie(str(s)) for s in shapes.subjects(RDF.type, sh_node)),
            "classes": classes, "properties": props, "concepts": concepts}


def summary() -> list[dict[str, Any]]:
    out = []
    for m in catalog():
        d = describe(m["id"])
        out.append({k: d[k] for k in ("id", "prefix", "namespace", "iri", "status", "version", "title", "description",
                                      "imports", "sha256", "shapes_sha256")}
                   | {"classes": len(d["classes"]), "properties": len(d["properties"]),
                      "concepts": len(d["concepts"]), "shapes": len(d["shapes"])})
    return out
