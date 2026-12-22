"""Tenant-scoped RDF export and SHACL validation.

The graph is built from the caller's tenant connection on every call. This module keeps it nowhere; the
background job alone keeps a working copy for its own duration (``packages/semantic/jobs.py``, owner decision D-9). Its
content hash is taken over sorted N-Triples, so it is the same for every serialisation of the
same data. Validation never repairs anything: it reports.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any

from pyshacl import validate as shacl_validate
from rdflib import RDF, Graph, URIRef
from sqlalchemy import Connection

from packages.compliance.service import list_controls, list_obligations
from packages.compliance.status import RULES_VERSION
from packages.semantic import mapping as mp
from packages.semantic.registry import STANDARD_PREFIXES, curie, ontology_graph, prefixes, shapes_graph

FORMATS = {"turtle": "text/turtle", "json-ld": "application/ld+json", "nt": "application/n-triples"}
# Limits for a request, from one measurement (docs/performance.md): a 10,000-asset tenant is about
# 480,000 triples, takes 16 s to build, 4 minutes and 1.2 GB to validate. scripts/rdf_export.py has no limit.
MAX_ENTITIES_PER_KIND = 2_000
MAX_VALIDATE_TRIPLES = 20_000
MAX_REPORTED_RESULTS = 200
SH = STANDARD_PREFIXES["sh"]
NOTE = ("The export is a view of this tenant's records at one moment. It contains only what the mapping covers, "
        "keeps every relationship's kind of claim, and is not a statement that the records are correct.")


class ExportTooLarge(Exception):
    def __init__(self, kind: str, limit: int):
        super().__init__(f"more than {limit} {kind} records")
        self.kind, self.limit = kind, limit


def build_graph(conn: Connection, tenant: dict[str, Any], now: datetime | None = None,
                max_per_kind: int | None = MAX_ENTITIES_PER_KIND) -> tuple[Graph, dict[str, Any]]:
    """Every mapped record of the connection's tenant as one RDF graph, with counts per kind."""
    tid = str(tenant["id"])
    lim = (max_per_kind + 1) if max_per_kind is not None else 2_000_000_000
    g = Graph()
    for p, ns in {**prefixes(), **STANDARD_PREFIXES}.items():
        g.bind(p, ns)
    t = mp.tenant_iri(tid)
    g.add((t, RDF.type, mp.iri("core:Tenant")))
    for triple in mp.field_triples(t, mp.Field("id", "core:identifier"), tid) + mp.field_triples(
            t, mp.Field("slug", "core:externalIdentifier"), tenant.get("slug")) + mp.field_triples(
            t, mp.Field("name", "core:name"), tenant.get("name")):
        g.add(triple)
    counts: dict[str, int] = {}
    for m in mp.ENTITIES:
        found = mp.fetch(conn, m, lim)
        if max_per_kind is not None and len(found) > max_per_kind:
            raise ExportTooLarge(m.kind, max_per_kind)
        counts[m.kind] = len(found)
        for row in found:
            for triple in mp.entity_triples(tid, m, row):
                g.add(triple)
    # Control status is derived here, as everywhere else, and never read from a column.
    controls = list_controls(conn, now)
    for o in list_obligations(conn, now, controls=controls):
        s = mp.entity_iri(tid, "obligation", o["id"])
        g.add((s, mp.iri("ctl:obligationStatusAtExport"), mp.iri(mp.STATUS_CONCEPTS[o["status"]])))
        for triple in mp.field_triples(s, mp.Field("rules_version", "ctl:statusRulesVersion"), RULES_VERSION):
            g.add(triple)
    for c in controls:
        s = mp.entity_iri(tid, "control", c["id"])
        g.add((s, mp.iri("ctl:statusAtExport"), mp.iri(mp.STATUS_CONCEPTS[c["status"]])))
        for triple in mp.field_triples(s, mp.Field("rules_version", "ctl:statusRulesVersion"), c["rules_version"]):
            g.add(triple)
    relations: dict[str, int] = {}
    for r in mp.RELATIONS:
        found = mp.fetch(conn, r, lim)
        if max_per_kind is not None and len(found) > max_per_kind:
            raise ExportTooLarge(r.name, max_per_kind)
        relations[r.name] = len(found)
        for row in found:
            for triple in mp.relation_triples(tid, r, row):
                g.add(triple)
    stats = {"tenant_id": tid, "mapping_version": mp.MAPPING_VERSION, "entities": counts, "relationships": relations,
             "triples": len(g), "content_sha256": content_hash(g)}
    return g, stats


def ntriples(g: Graph) -> str:
    # Split on the line feed only: a name may hold U+2028 or a form feed, which splitlines() would cut a statement at.
    lines = sorted(ln for ln in g.serialize(format="nt").split("\n") if ln.strip())
    return "\n".join(lines) + ("\n" if lines else "")


def content_hash(g: Graph) -> str:
    return hashlib.sha256(ntriples(g).encode()).hexdigest()


def serialize(g: Graph, fmt: str) -> str:
    """Deterministic text for a graph: the same graph always gives the same bytes."""
    if fmt == "nt":
        return ntriples(g)
    if fmt == "turtle":
        return g.serialize(format="turtle")
    if fmt == "json-ld":
        context = {**prefixes(), **{k: STANDARD_PREFIXES[k] for k in ("rdf", "xsd")}}
        doc = json.loads(g.serialize(format="json-ld", context=context, auto_compact=True))
        if "@graph" in doc:
            doc["@graph"] = sorted(doc["@graph"], key=lambda n: n.get("@id", ""))
        # A property with several values is a set in RDF: write it in one order, whatever order the rows came in.
        # A graph with one subject has no "@graph": the document is then that one node.
        for node in doc.get("@graph", [doc]):
            for k, v in node.items():
                if isinstance(v, list) and k not in ("@list", "@graph"):
                    node[k] = sorted(v, key=lambda x: json.dumps(x, sort_keys=True, ensure_ascii=False))
        return json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    raise ValueError(f"unknown format {fmt!r}")


def _result_key(r: dict[str, Any]) -> tuple[str, str, str, str]:
    return (r["focus"], r["_shape"], r["path_iri"], r["message"])


class _FocusNodes(list):
    """The node list handed to the checker, with membership answered from a set.

    pyshacl asks ``target in focus_nodes`` once for every target of every shape. With a plain list that compares each
    target with each listed node: measured on a 10,000-asset tenant, about 45 ms per listed node, four times the cost of
    checking the node. The answers are the same; only the lookup differs."""

    def __init__(self, items: Any = ()) -> None:
        super().__init__(items)
        self._members = frozenset(self)

    def __contains__(self, item: object) -> bool:
        return item in self._members


def _fast_focus_lookup() -> bool:
    """Make the checker keep its node list as ``_FocusNodes``. It copies the list it is given, so this wraps the method
    that hands the copy to the executor. If that method is not there (another pyshacl version) nothing is changed and
    the check is only slower. Returns whether the wrapper is in place."""
    from pyshacl import validator as v
    original = getattr(v.Validator, "make_executor", None)
    if original is None:
        return False
    if getattr(original, "_acip_focus", False):
        return True

    def make_executor(self: Any) -> Any:
        executor = original(self)
        nodes = getattr(executor, "focus_nodes", None)
        if type(nodes) is list:
            executor.focus_nodes = _FocusNodes(nodes)
        return executor

    make_executor._acip_focus = True  # type: ignore[attr-defined]
    v.Validator.make_executor = make_executor  # type: ignore[method-assign]
    return True


FAST_FOCUS_LOOKUP = _fast_focus_lookup()


def with_ontology(g: Graph) -> Graph:
    """Add the ontology's statements to a data graph, in place, as the checker would do on a copy for every call.
    For a caller that checks one graph many times: pass the result to ``check_nodes`` with ``has_ontology=True``."""
    for triple in ontology_graph():
        g.add(triple)
    return g


def check_nodes(g: Graph, focus_nodes: list[Any] | None = None, has_ontology: bool = False) -> tuple[bool, list[dict[str, Any]]]:
    """Check a data graph, or only the given nodes of it, against every shipped shape. Returns whether it conforms
    and every result, in a fixed order. Checking a graph node batch by node batch gives the results of checking it whole.
    With ``has_ontology`` the graph already holds the ontology (see ``with_ontology``) and is not copied."""
    extra: dict[str, Any] = {"focus_nodes": focus_nodes} if focus_nodes is not None else {}
    if not has_ontology:
        extra["ont_graph"] = ontology_graph()
    conforms, report, _ = shacl_validate(g, shacl_graph=shapes_graph(), inference="none",
                                         advanced=False, meta_shacl=False, allow_warnings=False, **extra)
    results = []
    for r in report.subjects(RDF.type, URIRef(SH + "ValidationResult")):
        shape = report.value(r, URIRef(SH + "sourceShape"))
        # A property shape is a blank node; name the node shape that owns it.
        owner = next(iter(shapes_graph().subjects(URIRef(SH + "property"), shape)), shape) if shape is not None else None
        path = report.value(r, URIRef(SH + "resultPath"))
        results.append({"focus": str(report.value(r, URIRef(SH + "focusNode"))),
                        "shape": curie(str(owner)) if isinstance(owner, URIRef) else None,
                        "path": curie(str(path)) if isinstance(path, URIRef) else None,
                        "message": str(report.value(r, URIRef(SH + "resultMessage")) or ""),
                        "severity": str(report.value(r, URIRef(SH + "resultSeverity"))).rsplit("#", 1)[-1],
                        "_shape": str(owner), "path_iri": str(path)})
    results.sort(key=_result_key)
    return bool(conforms), results


def merge_results(kept: list[dict[str, Any]], more: list[dict[str, Any]], limit: int = MAX_REPORTED_RESULTS) -> list[dict[str, Any]]:
    """The first ``limit`` results of two lists in the fixed order; both keep their sort fields until ``public``."""
    return sorted(kept + more, key=_result_key)[:limit]


def public(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{k: v for k, v in r.items() if k not in ("_shape", "path_iri")} for r in results]


def count_by_shape(results: list[dict[str, Any]], into: dict[str, int] | None = None) -> dict[str, int]:
    by_shape = dict(into or {})
    for r in results:
        by_shape[r["shape"] or "unknown"] = by_shape.get(r["shape"] or "unknown", 0) + 1
    return dict(sorted(by_shape.items()))


def shape_count() -> int:
    return len(set(shapes_graph().subjects(RDF.type, URIRef(SH + "NodeShape"))))


def validate_graph(g: Graph, max_triples: int | None = -1) -> dict[str, Any]:
    """Check a data graph against every shipped shape. ``conforms`` is None when nothing was checked.
    ``max_triples`` defaults to the request limit; the background job passes its own."""
    limit = MAX_VALIDATE_TRIPLES if max_triples == -1 else max_triples
    out: dict[str, Any] = {"validated": False, "conforms": None, "triples": len(g), "results": [], "result_count": 0,
                           "by_shape": {}, "shapes": shape_count()}
    if limit is not None and len(g) > limit:
        return out | {"reason": "too_large", "limit": limit}
    conforms, results = check_nodes(g)
    return out | {"validated": True, "conforms": conforms, "result_count": len(results),
                  "results": public(results[:MAX_REPORTED_RESULTS]), "by_shape": count_by_shape(results)}
