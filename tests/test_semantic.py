"""Semantic layer (096): versioned ontology modules, SHACL shapes, the record-to-RDF mapping, and
tenant-scoped RDF export and validation."""
import json
import re
from datetime import UTC, datetime
from decimal import Decimal

import pytest
from rdflib import RDF, Graph, URIRef

from apps.api.routes import semantic as semantic_routes
from packages.core.db import execute, rows, scalar, tenant_conn
from packages.semantic import export as sem
from packages.semantic import mapping as mp
from packages.semantic import registry, selfcheck
from tests.test_attack import load as load_techniques
from tests.test_compliance import CATALOG, evidence, setup, submit

NOW = datetime(2026, 12, 1, tzinfo=UTC)
MODULES = ["core", "asset", "vulnerability", "service", "evidence", "identity", "detection", "control", "ai"]


def _tenant(t) -> dict:
    return {"id": t.id, "slug": t.slug, "name": "Test tenant"}


def _graph(t, **kw):
    with t.conn() as c:
        return sem.build_graph(c, _tenant(t), now=NOW, **kw)


def _seed_all(t) -> dict:
    """Inventory, findings, services, plus a control with accepted evidence scoped to an asset."""
    t.seed()
    load_techniques(t)
    controls = setup(t)
    first, second = sorted(controls)[:2]
    submit(t, controls[first], evidence(t, "patch report"), "pass")
    submit(t, controls[second], evidence(t, "failed check"), "fail")
    # One obligation reviewed as applicable with one of its control mappings reviewed, one as not applicable, the rest untouched.
    obs = {o["obligation_ref"]: o for o in t.get("/obligations").json()["items"]}
    refs = sorted(obs)
    mapped = t.get(f"/obligations/{obs[refs[0]]['id']}").json()["controls"]
    for ob, body in ((obs[refs[0]], {"applicability": "applicable", "rationale": "Applies to the synthetic systems.",
                                     "reviewed_control_ids": [mapped[0]["id"]]}),
                     (obs[refs[1]], {"applicability": "not_applicable", "rationale": "Out of scope for this synthetic tenant."})):
        r = t.post(f"/obligations/{ob['id']}/review", body, role="approver")
        assert r.status_code == 200, r.text
    alerts = t.get("/alerts").json()["items"]
    r = t.post("/incidents", {"title": "Semantic test case", "severity": "medium", "alert_ids": [alerts[0]["id"]]})
    assert r.status_code == 201, r.text
    asset = t.get("/assets").json()["items"][0]["id"]
    r = t.post(f"/controls/{controls[first]['id']}/assets", {"asset_ids": [asset]})
    assert r.status_code in (200, 201), r.text
    t.drain()
    return controls


# ---- ontology artefacts (no database) ------------------------------------------------------------

def test_every_module_is_versioned_described_and_refers_only_to_defined_terms():
    assert [m["id"] for m in registry.catalog()] == MODULES
    assert selfcheck.structure_problems() == []
    for s in registry.summary():
        assert s["version"] == ("1.1.0" if s["id"] in ("control", "ai") else "1.0.0") and s["iri"] == f"urn:acip:ont:{s['id']}" and s["status"] == "draft"
        assert s["classes"] >= 1 and s["properties"] >= 4 and s["shapes"] >= 1 and re.fullmatch(r"[0-9a-f]{64}", s["sha256"])
    core = registry.describe("core")
    kinds = {c["curie"] for c in core["concepts"] if c["scheme"] == "core:AssertionKindScheme"}
    assert kinds == {"core:Observed", "core:ImportedClaim", "core:Declared", "core:Inferred", "core:Hypothesis",
                     "core:Simulated", "core:Verified", "core:Disputed"}
    finding = next(c for c in registry.describe("vulnerability")["classes"] if c["curie"] == "vuln:VulnerabilityFinding")
    assert "core:QualifiedStatement" in finding["subclass_of"] and "inferred" in finding["comment"]
    assert registry.describe("nope") is None
    # No module copies another vocabulary's terms into its own file: standards are referenced by IRI only.
    for m in MODULES:
        subjects = {str(s) for s in registry.module_graph(m).subjects() if isinstance(s, URIRef)}
        assert all(s.startswith("urn:acip:ont:") for s in subjects), sorted(s for s in subjects if not s.startswith("urn:acip:ont:"))


def test_shapes_accept_the_example_reject_every_invalid_case_and_the_competency_questions_are_answered():
    report = selfcheck.run()
    assert report["ok"], report["failed"]
    assert report["checks"] == 2 + len(selfcheck.invalid_cases()) + len(selfcheck.competency_questions())
    assert len(selfcheck.invalid_cases()) >= 15 and len(selfcheck.competency_questions()) >= 10
    # Every shipped node shape is exercised by at least one invalid case.
    all_shapes = {s for m in MODULES for s in registry.describe(m)["shapes"]}
    assert all_shapes - {c["shape"] for c in selfcheck.invalid_cases()} <= {"shp:TenantShape"}


def test_mapping_keeps_claim_kinds_apart_and_gives_stable_identifiers():
    d = mp.describe()
    assert d["version"] == "semantic-mapping-1.4"
    kinds = {r["name"]: r["assertion_kind"] for r in d["relationships"]}
    assert kinds == {"hosts": "core:ImportedClaim", "supports": "core:Declared", "depends_on": "core:Declared",
                     "applies_to": "core:Declared", "evidence_supports": "core:Declared", "evidence_contradicts": "core:Declared",
                     "requires": "core:Declared", "authorized_for": "core:Declared", "groups": "core:Declared",
                     "resembles": "core:Inferred",
                     **{k: "core:Declared" for k in ("ai_runs_on", "ai_acts_as", "ai_delegates_to", "ai_delegated_by", "ai_narrows",
                                                     "ai_permits_tool", "ai_permits_destination", "ai_uses_component",
                                                     "ai_may_retrieve", "ai_stated_link")},
                     # Derived from stored decision records: "a decision was asked for", never a declaration or an observation.
                     "ai_requested_tool": "core:Inferred", "ai_requested_destination": "core:Inferred"}
    assert not any(k in ("core:Observed", "core:Verified") for k in kinds.values())       # nothing here is observed or verified
    assert next(e for e in d["entities"] if e["kind"] == "finding")["assertion_kind"] == "core:Inferred"
    # Every class and property the mapping names exists in the ontology.
    g = registry.ontology_graph()
    for e in mp.ENTITIES:
        for curie in [e.cls, *(f.prop for f in e.fields), *(p for _, p, _ in e.links)]:
            assert (mp.iri(curie), RDF.type, None) in g, curie
    for r in mp.RELATIONS:
        assert (mp.iri(r.predicate), RDF.type, None) in g and (mp.iri(r.assertion_kind), RDF.type, None) in g
    t, a = "11111111-1111-4111-8111-111111111111", "00000000-0000-4000-8000-000000000001"
    assert str(mp.entity_iri(t, "asset", a)) == f"urn:acip:tenant:{t}:asset:{a}"
    assert str(mp.reference_iri("vulnerability", "CVE-2024-1 x/y")) == "urn:acip:ref:vulnerability:CVE-2024-1%20x%2Fy"
    with pytest.raises(ValueError):
        mp.entity_iri(t, "asset", "x> <urn:evil")                                         # only UUIDs reach an IRI
    with pytest.raises(ValueError, match="no concept"):
        mp.field_triples(URIRef("urn:x"), mp.ENTITY_BY_KIND["asset"].fields[9], "unheard-of")   # unknown value is an error, not a guess
    assert mp.field_triples(URIRef("urn:x"), mp.Field("x", "asset:internetExposed", "boolean"), None) == []   # unknown stays absent


# ---- export and validation (database) ------------------------------------------------------------

def _norm(v):
    if isinstance(v, Decimal | float | int) and not isinstance(v, bool):
        return Decimal(str(v)).normalize()
    if isinstance(v, datetime):
        return v.astimezone(UTC)
    if isinstance(v, list):
        return sorted(str(x) for x in v)
    return None if v == "" else str(v) if hasattr(v, "hex") and not isinstance(v, str | bytes) else v


def test_every_mapped_record_round_trips_through_rdf(tenant_a):
    _seed_all(tenant_a)
    g, stats = _graph(tenant_a)
    assert all(stats["entities"][k] >= 1 for k in ("asset", "component", "service", "vulnerability", "finding", "evidence", "control", "obligation", "identity", "alert", "incident", "technique"))
    checked = 0
    with tenant_a.conn() as c:
        for m in mp.ENTITIES:
            for row in mp.fetch(c, m, 10_000):
                back = mp.record_from_graph(g, m, mp.subject_for(tenant_a.id, m, row))
                want = {k: _norm(row[k]) for k in back}
                assert {k: _norm(v) for k, v in back.items()} == want, (m.kind, row[m.key])
                checked += 1
    assert checked == sum(stats["entities"].values())


def test_export_is_deterministic_and_every_format_carries_the_same_graph(tenant_a):
    _seed_all(tenant_a)
    g1, s1 = _graph(tenant_a)
    g2, s2 = _graph(tenant_a)
    assert s1 == s2 and s1["content_sha256"] == sem.content_hash(g2) and s1["triples"] == len(g1) > 100
    for fmt, parser in (("turtle", "turtle"), ("json-ld", "json-ld"), ("nt", "nt")):
        text = sem.serialize(g1, fmt)
        assert text == sem.serialize(g2, fmt)                                              # same bytes for the same data
        assert sem.content_hash(Graph().parse(data=text, format=parser)) == s1["content_sha256"], fmt
    assert json.loads(sem.serialize(g1, "json-ld"))["@context"]["core"] == "urn:acip:ont:core#"
    with pytest.raises(ValueError):
        sem.serialize(g1, "rdfxml")
    # The export holds no blank nodes, so it can be compared line by line.
    assert "_:" not in sem.ntriples(g1)


def test_seeded_tenant_conforms_and_answers_the_competency_questions(tenant_a):
    controls = _seed_all(tenant_a)
    g, stats = _graph(tenant_a)
    report = sem.validate_graph(g)
    assert report["validated"] and report["conforms"] is True and report["results"] == [], report["results"][:3]
    assert stats["relationships"]["evidence_supports"] == 1 and stats["relationships"]["evidence_contradicts"] == 1
    assert stats["relationships"]["applies_to"] == 1 and stats["relationships"]["hosts"] == stats["entities"]["component"]
    q = {x["id"]: x["sparql"] for x in selfcheck.competency_questions()}
    assert selfcheck.answer(g, q["CQ-03"]) == [] and selfcheck.answer(g, q["CQ-09"]) == []
    kinds = dict(selfcheck.answer(g, q["CQ-08"]))
    assert set(kinds) == {"urn:acip:ont:core#Declared", "urn:acip:ont:core#ImportedClaim", "urn:acip:ont:core#Inferred"}
    assert sum(int(n) for n in kinds.values()) == sum(stats["relationships"].values())
    # The derived control status in the export is the one the compliance API derives, and it is in no column.
    api = {c["control_ref"]: c["status"] for c in tenant_a.get("/controls").json()["items"]}
    exported = {str(ref): str(st).rsplit("#", 1)[1] for ref, st in g.query(
        "SELECT ?ref ?st WHERE { ?c <urn:acip:ont:control#controlRef> ?ref ; <urn:acip:ont:control#statusAtExport> ?st }")}
    concept = {v.split(":")[1]: k for k, v in mp.STATUS_CONCEPTS.items()}
    assert {r: concept[s] for r, s in exported.items()} == api and set(api.values()) >= {"pass", "fail", "not_assessed"}
    assert len(api) == len(controls)
    # The same holds for obligations, and only reviewed mappings are exported as "requires".
    api_ob = {o["obligation_ref"]: (o["status"], o["reviewed_mappings"]) for o in tenant_a.get("/obligations").json()["items"]}
    exported_ob = {str(ref): (concept[str(st).rsplit("#", 1)[1]], int(n)) for ref, st, n in g.query(
        """SELECT ?ref ?st (COUNT(?c) AS ?n) WHERE { ?o <urn:acip:ont:control#obligationRef> ?ref ;
           <urn:acip:ont:control#obligationStatusAtExport> ?st . OPTIONAL { ?o <urn:acip:ont:control#requires> ?c } } GROUP BY ?ref ?st""")}
    assert exported_ob == api_ob and {s for s, _ in api_ob.values()} >= {"not_assessed", "not_applicable"}
    assert stats["relationships"]["requires"] == 1 and sum(n for _, n in api_ob.values()) == 1
    assert len(selfcheck.answer(g, q["CQ-11"])) == 1 and len(selfcheck.answer(g, q["CQ-12"])) >= 1
    # Alerts are inferences; what their rule resembles is exported exactly as the alert API shows it, as a claim.
    assert selfcheck.answer(g, q["CQ-16"]) == [] and stats["relationships"]["groups"] == 1
    shown = {(a["id"], t["external_id"]) for a in tenant_a.get("/alerts").json()["items"]
             for t in tenant_a.get(f"/alerts/{a['id']}").json().get("techniques", []) if t["loaded"]}
    exported_t = {(str(a).rsplit(":", 1)[1], str(t)) for a, t in g.query(
        "SELECT ?a ?id WHERE { ?a <urn:acip:ont:detection#resembles> ?t . ?t <urn:acip:ont:core#identifier> ?id }")}
    assert exported_t == shown and shown and stats["relationships"]["resembles"] == len(shown)
    assert stats["relationships"]["authorized_for"] == 4 and stats["entities"]["identity"] == 3
    with tenant_a.conn() as c:
        assert "status" not in {r["column_name"] for r in rows(
            c, "SELECT column_name FROM information_schema.columns WHERE table_name = 'controls'")}


def test_validation_reports_bad_data_and_repairs_nothing(tenant_a):
    _seed_all(tenant_a)
    with tenant_conn(tenant_a.admin, tenant_a.id) as c:                                    # as an import defect would leave it
        cid = scalar(c, "SELECT id FROM software_components WHERE tenant_id = :t AND removed_at IS NULL ORDER BY id LIMIT 1", t=tenant_a.id)
        execute(c, "UPDATE software_components SET purl = 'not-a-package-url' WHERE id = :i", i=cid)
    g, _ = _graph(tenant_a)
    report = sem.validate_graph(g)
    assert report["conforms"] is False and report["by_shape"] == {"shp:SoftwareComponentShape": 1}
    r = report["results"][0]
    assert r["focus"] == f"urn:acip:tenant:{tenant_a.id}:component:{cid}" and r["path"] == "asset:purl" and "pkg:" in r["message"]
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT purl FROM software_components WHERE id = :i", i=cid) == "not-a-package-url"


def test_removed_components_and_their_findings_are_left_out_together(tenant_a):
    _seed_all(tenant_a)
    _, before = _graph(tenant_a)
    with tenant_conn(tenant_a.admin, tenant_a.id) as c:
        cid = scalar(c, """SELECT component_id FROM vulnerability_findings WHERE tenant_id = :t ORDER BY id LIMIT 1""", t=tenant_a.id)
        n = scalar(c, "SELECT count(*) FROM vulnerability_findings WHERE component_id = :i", i=cid)
        execute(c, "UPDATE software_components SET removed_at = now() WHERE id = :i", i=cid)
    g, after = _graph(tenant_a)
    assert after["entities"]["component"] == before["entities"]["component"] - 1
    assert after["entities"]["finding"] == before["entities"]["finding"] - n
    assert sem.validate_graph(g)["conforms"] is True                                       # no finding points at a missing component


@pytest.mark.security
def test_a_tenants_export_contains_only_its_own_records(tenant_a, tenant_b):
    _seed_all(tenant_a)
    _seed_all(tenant_b)
    ga, sa = _graph(tenant_a)
    gb, sb = _graph(tenant_b)
    assert sa["entities"] == sb["entities"] and sa["content_sha256"] != sb["content_sha256"]
    for own, other, g in ((tenant_a, tenant_b, ga), (tenant_b, tenant_a, gb)):
        text = sem.ntriples(g)
        assert other.id not in text and other.slug not in text
        tenant_iris = set(re.findall(r"<(urn:acip:tenant:[^>]+)>", text))
        assert tenant_iris and all(i.startswith(f"urn:acip:tenant:{own.id}") for i in tenant_iris)
        assert set(g.objects(None, mp.iri("core:inTenant"))) == {mp.tenant_iri(own.id)}
    # Shared reference records are the only subjects both exports have in common, and they carry no tenant.
    shared = {s for s in ga.subjects() if isinstance(s, URIRef)} & {s for s in gb.subjects() if isinstance(s, URIRef)}
    assert shared and all(str(s).startswith(("urn:acip:ref:vulnerability:", "urn:acip:ref:technique:")) for s in shared)
    assert all(ga.value(s, mp.iri("core:inTenant")) is None for s in shared)
    # Through the API, with the other tenant's token.
    body = tenant_b.get("/semantic/export", role="analyst", params={"format": "nt"})
    assert body.status_code == 200 and tenant_a.id not in body.text and tenant_b.id in body.text
    # A connection without a tenant sees nothing at all.
    with tenant_a.app.begin() as c:
        g0, s0 = sem.build_graph(c, {"id": tenant_a.id, "slug": "x", "name": "x"}, now=NOW)
    assert sum(s0["entities"].values()) == 0 and sum(s0["relationships"].values()) == 0


@pytest.mark.security
def test_semantic_api_is_read_only_scoped_by_role_audited_and_bounded(tenant_a, monkeypatch):
    _seed_all(tenant_a)
    # No endpoint takes RDF, SPARQL or any other body from a caller.
    # The one exception queues a check of the caller's own tenant and takes no body at all.
    writes = [r for r in semantic_routes.router.routes if r.methods != {"GET"}]
    assert [(r.path, r.methods) for r in writes] == [("/semantic/validations", {"POST"})] and writes[0].body_field is None
    assert not [r.path for r in semantic_routes.router.routes if "sparql" in r.path or "query" in r.path]
    assert tenant_a.client.get("/api/v1/ontologies").status_code == 401

    cat = tenant_a.get("/ontologies", role="viewer").json()
    assert [m["id"] for m in cat["items"]] == MODULES and "placeholder" in cat["note"]
    one = tenant_a.get("/ontologies/asset", role="viewer").json()
    assert {c["curie"] for c in one["classes"]} >= {"asset:Asset", "asset:SoftwareComponent"} and one["version"] == "1.0.0"
    assert tenant_a.get("/ontologies/nope").status_code == 404
    assert tenant_a.get("/ontologies/..%2Fcatalog").status_code == 404
    maps = tenant_a.get("/semantic/mappings", role="viewer").json()
    assert {e["kind"] for e in maps["entities"]} == {e.kind for e in mp.ENTITIES} and "events" in maps["not_mapped"]

    val = tenant_a.get("/semantic/validate", role="viewer").json()
    assert val["validated"] and val["conforms"] is True and val["triples"] > 100 and "not a statement" in val["note"]
    summ = tenant_a.get("/semantic/summary", role="viewer").json()
    assert summ["content_sha256"] == val["content_sha256"] and summ["formats"] == ["json-ld", "nt", "turtle"]

    with tenant_a.conn() as c:
        before = scalar(c, "SELECT count(*) FROM audit_log WHERE action = 'semantic.export'")
    assert tenant_a.get("/semantic/export", role="viewer").status_code == 403           # export needs export.create
    assert tenant_a.get("/semantic/export", role="analyst", params={"format": "rdfxml"}).status_code == 422
    r = tenant_a.get("/semantic/export", role="auditor", params={"format": "json-ld"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/ld+json")
    assert r.headers["x-acip-content-sha256"] == val["content_sha256"] and r.headers["x-acip-mapping-version"] == mp.MAPPING_VERSION
    assert sem.content_hash(Graph().parse(data=r.text, format="json-ld")) == val["content_sha256"]
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM audit_log WHERE action = 'semantic.export'") == before + 1
        last = rows(c, "SELECT decision, reason FROM audit_log WHERE action = 'semantic.export' ORDER BY seq DESC LIMIT 1")[0]
    assert last["decision"] == "allow" and "json-ld" in last["reason"]

    # Bounds: too many records is a refusal, and a graph too large to validate is 'not validated', never 'conforms'.
    monkeypatch.setattr(sem, "MAX_ENTITIES_PER_KIND", 1)
    big = tenant_a.get("/semantic/export", role="analyst")
    assert big.status_code == 413 and big.json()["error"]["code"] == "export_too_large"
    monkeypatch.setattr(sem, "MAX_ENTITIES_PER_KIND", 2_000)
    monkeypatch.setattr(sem, "MAX_VALIDATE_TRIPLES", 10)
    skipped = tenant_a.get("/semantic/validate").json()
    assert skipped["validated"] is False and skipped["conforms"] is None and skipped["reason"] == "too_large"


def test_script_exports_validates_and_checks_the_ontology(tenant_a, tmp_path, capsys):
    from scripts import rdf_export
    _seed_all(tenant_a)
    assert rdf_export.main(["--ontology"]) == 0 and json.loads(capsys.readouterr().out)["ok"] is True
    out = tmp_path / "t.ttl"
    assert rdf_export.main(["--tenant", tenant_a.slug, "-o", str(out)]) == 0
    capsys.readouterr()
    assert (mp.tenant_iri(tenant_a.id), RDF.type, mp.iri("core:Tenant")) in Graph().parse(out, format="turtle")
    assert rdf_export.main(["--tenant", tenant_a.slug, "--validate"]) == 0
    assert json.loads(capsys.readouterr().out)["conforms"] is True
    assert rdf_export.main(["--tenant", "no-such-tenant"]) == 1
    assert CATALOG["controls"]                                                             # the fixture this test relies on is not empty


def test_json_ld_is_the_same_text_whatever_order_the_statements_were_added_in():
    from rdflib import Graph, Literal, URIRef

    from packages.semantic.export import serialize
    s, p = URIRef("https://example.invalid/acip/a"), URIRef("https://example.invalid/acip/tag")
    texts = set()
    for order in (["b", "a", "c"], ["c", "b", "a"], ["a", "c", "b"]):
        g = Graph()
        for v in order:
            g.add((s, p, Literal(v)))
        texts.add(serialize(g, "json-ld"))
    assert len(texts) == 1
