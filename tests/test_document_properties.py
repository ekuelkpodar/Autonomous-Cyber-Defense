"""Generated damage to operator-supplied documents: no importer answers one with a server error.

Every importer reads a file a person exported from somewhere else: an SBOM, an ML-BOM, an SPDX 3 document, a cloud listing,
a sensor log, a compliance catalog, an inventory, an integration document. Those files are untrusted and often slightly
wrong. Each drawn case takes a bundled synthetic file that the importer accepts and damages it in one to three places
(a field removed, renamed, replaced by a value of another type or by odd text, a list emptied or doubled, a line cut),
then sends it. The answer must be the import, or a refusal that names a reason: never a server error.
"""
import copy
import json
import os
import pathlib
from datetime import UTC, datetime, timedelta

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from packages.aigov import demo
from tests.test_ai_integrations import enabled

pytestmark = pytest.mark.security

F = pathlib.Path(__file__).parent.parent / "fixtures/synthetic"
MAP = {"10.20.0.11": "demo-web-01", "10.20.0.12": "demo-workstation-01", "demo-workstation-01": "demo-workstation-01"}
ODD = st.one_of(st.none(), st.booleans(), st.integers(-2 ** 70, 2 ** 70), st.floats(allow_nan=False, allow_infinity=False), st.text(max_size=40),
                st.sampled_from(["", " ", "x\x00y", "é\u202e", "a" * 5000, "-1", "1e999", "9999-99-99", "0001-01-01T00:00:00Z", "../../x", "{}", "null"]),
                st.just([]), st.just({}), st.just([[]]), st.just({"": None}), st.lists(st.integers(), max_size=3))
_tally: dict = {}


def _load(name: str):
    return json.loads((F / name).read_text())


def _lines(name: str) -> list:
    return [json.loads(line) for line in (F / name).read_text().splitlines() if line.strip()]


def _paths(doc, at=(), depth=0):
    """Every place in a document: the path to each value, containers included."""
    yield at
    if depth < 9:
        for key, value in (doc.items() if isinstance(doc, dict) else enumerate(doc) if isinstance(doc, list) else ()):
            yield from _paths(value, (*at, key), depth + 1)


def _damage(doc, data):
    doc = copy.deepcopy(doc)
    for n in range(data.draw(st.sampled_from((1, 1, 2, 3)), label="places")):
        paths = [p for p in _paths(doc) if p]
        if not paths:
            break
        path = data.draw(st.sampled_from(paths), label=f"place {n}")
        parent = doc
        for key in path[:-1]:
            parent = parent[key]
        key, held = path[-1], parent[path[-1]]
        how = data.draw(st.sampled_from(("remove", "replace", "replace", "retype", "rename", "empty", "double")), label=f"damage {n}")
        if how == "remove":
            del parent[key]
        elif how == "replace":
            parent[key] = copy.deepcopy(data.draw(ODD, label=f"value {n}"))       # a copy: a later step may change it in place
        elif how == "retype":
            parent[key] = [held] if not isinstance(held, list) else {"0": held} if held else "x"
        elif how == "rename" and isinstance(parent, dict):
            parent[data.draw(st.sampled_from(["", "id", "name", "type", "x", str(key).upper(), str(key) + " "]), label=f"name {n}")] = parent.pop(key)
        elif how == "empty" and isinstance(held, list | dict | str):
            parent[key] = type(held)()
        elif how == "double" and isinstance(held, list) and held:
            parent[key] = held + held
    return doc


class _Plain:
    """Stands in for the drawn data when a file is sent undamaged."""
    @staticmethod
    def draw(strategy, label=None):
        return "no"


def _post(t, path, body, role="analyst"):
    return t.post(path, body, role=role)


def _raw(t, url, text):
    return t.client.post("/api/v1" + url, headers=t.h("analyst"), content=text)


def _text(records, data) -> str:
    """Line-delimited JSON as an exporter writes it, sometimes with a line cut short or a line that is not JSON."""
    lines = [json.dumps(r) if not isinstance(r, str) else r for r in (records if isinstance(records, list) else [records])]
    cut = data.draw(st.sampled_from(("no", "no", "no", "cut", "junk", "blank")), label="line damage")
    if cut == "cut" and lines:
        lines[-1] = lines[-1][:max(1, len(lines[-1]) // 2)]
    elif cut == "junk":
        lines.insert(len(lines) // 2, data.draw(st.text(max_size=60), label="junk line"))
    elif cut == "blank":
        lines.insert(0, "")
    return "\n".join(lines) or "x"


def _cases(t) -> dict:
    when = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    now = datetime.now(UTC)
    cloud = lambda fmt: lambda d, data: _post(t, "/ai/cloud/exports", {"format": fmt, "data_label": "synthetic", "exported_at": when, "document": d})   # noqa: E731
    sensor = lambda fmt: lambda d, data: _post(t, "/imports/telemetry", {"format": fmt, "content": _text(d, data), "asset_map": MAP,                    # noqa: E731
                                                                         "classification": "synthetic"})
    cases = {
        "ml-bom": (_load("demo_ml_bom.cdx.json"), lambda d, data: _post(t, "/ai/supply-chain/ml-bom", {"data_label": "synthetic", "document": d})),
        "spdx-ai": (_load("demo_ai_bom.spdx3.json"), lambda d, data: _post(t, "/ai/supply-chain/spdx-ai", {"data_label": "synthetic", "document": d})),
        "cloud-aws": (_load("cloud/aws_tagging.json"), cloud("aws-tagging")),
        "cloud-azure": (_load("cloud/azure_resources.json"), cloud("azure-resources")),
        "cloud-gcp": (_lines("cloud/gcp_assets.ndjson"), lambda d, data: cloud("gcp-assets")(_text(d, data), data)),
        "sbom-cyclonedx": (_load("demo_web_sbom.cdx.json"), lambda d, data: _raw(t, "/imports/sbom?asset=demo-web-01", json.dumps(d))),
        "sbom-spdx": (_load("demo_web_sbom.spdx.json"), lambda d, data: _raw(t, "/imports/sbom?asset=demo-web-01", json.dumps(d))),
        "compliance": (_load("demo_compliance.json"), lambda d, data: _post(t, "/imports/compliance", d, "tenant_admin")),
        "inventory": (_load("demo_a_inventory.json"), lambda d, data: _post(t, "/imports/assets", d)),
        "events": (_load("demo_a_events.json"), lambda d, data: _post(t, "/imports/events", d)),
        "ai-inventory": (json.loads(json.dumps(demo.inventory(now), default=str)), lambda d, data: _post(t, "/ai/inventory", d)),
        "ai-events": ({"events": json.loads(json.dumps(demo.events(now), default=str))},
                      lambda d, data: _post(t, "/ai/events/batches", d)),
        "suricata": (_lines("telemetry/suricata_eve.json"), sensor("suricata-eve")),
        "zeek": (_lines("telemetry/zeek_notice.json"), sensor("zeek-notice")),
        "wazuh": (_lines("telemetry/wazuh_alerts.json"), sensor("wazuh-alerts")),
    }
    for name in ("ai_incident_references", "ci_intelligence_indicators", "cloud_ontology_resources", "network_dynamics_measures",
                 "regulatory_graph_obligations"):
        cases[f"integration-{name}"] = ({**_load(f"integrations/{name}.json"), "tenant_ref": t.slug},
                                        lambda d, data: _post(t, "/ai/integrations/documents/check", d))
    return cases


@pytest.fixture
def importers(tenant_a):
    """Once for all drawn cases: the demo inventory, and every file sent as it is. Each must be accepted, or the damaged
    copies would only show that a broken setup is refused."""
    tenant_a.seed()
    cases = _cases(tenant_a)
    _tally.clear()
    _tally.update(codes={}, accepted={})
    with enabled(tenant_a):
        whole = {name: send(doc, _Plain).status_code for name, (doc, send) in cases.items()}
    assert all(code in (200, 201) for code in whole.values()), {n: c for n, c in whole.items() if c not in (200, 201)}
    return cases


# The suite draws the same 1,200 damaged documents every time. ACIP_DOCUMENT_EXAMPLES=20000 draws that many at random (a hunt).
HUNT = int(os.environ.get("ACIP_DOCUMENT_EXAMPLES", "0"))


@settings(max_examples=HUNT or 1200, deadline=None, derandomize=not HUNT, suppress_health_check=list(HealthCheck), database=None)
@given(st.data())
def test_no_importer_answers_a_damaged_document_with_a_server_error(tenant_a, importers, data):
    name = data.draw(st.sampled_from(sorted(importers)), label="importer")
    doc, send = importers[name]
    with enabled(tenant_a):
        r = send(_damage(doc, data), data)
    assert r.status_code < 500, (name, r.status_code, r.text[:400])
    assert r.status_code != 401, name
    _tally["codes"][r.status_code] = _tally["codes"].get(r.status_code, 0) + 1
    if r.status_code in (200, 201):
        _tally["accepted"][name] = _tally["accepted"].get(name, 0) + 1
    else:
        # A refusal says why, in the application's own error form.
        assert r.json()["error"]["code"], (name, r.text[:200])


def test_the_damaged_documents_were_both_accepted_and_refused():
    """Runs after the test above and reads its tally: damage that every importer shrugs off, or that none survives, would
    say little about the importers."""
    if not _tally:
        pytest.skip("the generated test did not run in this session")
    codes = _tally["codes"]
    accepted = sum(n for code, n in codes.items() if code in (200, 201))
    assert sum(codes.values()) >= 1000 and accepted >= 150 and sum(codes.values()) - accepted >= 150, codes
    assert len(_tally["accepted"]) >= 15, sorted(_tally["accepted"])
