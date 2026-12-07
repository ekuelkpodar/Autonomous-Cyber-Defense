"""Alias suggestions from loaded reference data: narrow rules, explained, never applied by themselves."""
import json
import uuid

from packages.connectors.feeds import NvdConnector, sync_feed
from packages.core.db import scalar
from packages.detection.alias_suggest import suggest_aliases, variants


def _nvd(records):
    """records: (cve id, vendor, product). Test-only names; shared reference tables outlive a test."""
    return json.dumps({"timestamp": "2026-01-01T00:00:00.000", "vulnerabilities": [{"cve": {
        "id": cve, "lastModified": "2026-01-01T00:00:00.000", "descriptions": [{"lang": "en", "value": "test record"}],
        "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [{
            "vulnerable": True, "criteria": f"cpe:2.3:a:{vendor}:{product}:*:*:*:*:*:*:*:*", "versionEndExcluding": "9.0.0"}]}]}]}}
        for cve, vendor, product in records]}).encode()


def test_variants_are_few_and_each_has_a_reason():
    assert variants("acme_corp", "acme-web.server-2.4") == {
        "acme-web.server-2.4": "same_product_name", "acme_web_server_2_4": "separator_variant",
        "web.server-2.4": "vendor_prefix_removed", "web_server_2_4": "vendor_prefix_removed",
        "acme-web.server": "version_suffix_removed", "acme_web_server": "version_suffix_removed",
        "web.server": "version_suffix_removed", "web_server": "version_suffix_removed"}
    assert variants(None, "nginx") == {"nginx": "same_product_name"}
    assert variants("a", "a_tool") == {"a_tool": "same_product_name"}          # a one-letter vendor word proves nothing
    assert variants(None, "9") == {"9": "same_product_name"}                     # a bare number is not stripped to nothing


def test_suggestions_are_explained_and_only_a_person_applies_them(tenant_a, tenant_b):
    tag = "t" + uuid.uuid4().hex[:7]
    n = uuid.uuid4().int % 10**7
    v1, v2 = f"acipv{tag}", f"acipw{tag}"
    with tenant_a.conn() as c:
        sync_feed(c, tenant_a.id, NvdConnector(raw=_nvd([
            (f"CVE-2092-{n:07d}1", v1, f"web_server_{tag}"), (f"CVE-2092-{n:07d}2", v1, f"web_server_{tag}"),
            (f"CVE-2092-{n:07d}3", v2, f"web_server_{tag}"),                       # a second vendor publishes the same name
            (f"CVE-2092-{n:07d}4", v1, f"agent_{tag}"), (f"CVE-2092-{n:07d}5", v1, f"exact_{tag}")])))
    comps = [
        {"asset": "h1", "name": "a", "vendor": f"{v1} Software Foundation", "product": f"web_server_{tag}", "version": "1.0.0"},
        {"asset": "h1", "name": "b", "vendor": f"{v1} Software Foundation", "product": f"web_server_{tag}", "version": "2.0.0"},
        {"asset": "h1", "name": f"{v1}-agent-{tag}-3.1", "version": "3.1.0", "vendor": v1},
        {"asset": "h1", "name": "c", "vendor": v1, "product": f"exact_{tag}", "version": "1.0.0"},     # already that identity
        {"asset": "h1", "name": f"unrelated-{tag}", "version": "1.0.0"},
        {"asset": "h1", "name": "bad name!", "product": f"web_server_{tag} (x64)", "version": "1.0.0"}]  # not a usable alias name
    assert tenant_a.post("/imports/assets", {"assets": [{"external_id": "h1", "name": "h1", "asset_type": "server"}],
                                             "components": comps}).status_code == 201
    tenant_a.drain()

    def mine(t=tenant_a, role="viewer"):
        r = t.get("/product-aliases/suggestions", role=role)
        assert r.status_code == 200
        return [i for i in r.json()["items"] if tag in i["cpe_product"]], r.json()

    items, doc = mine()
    assert doc["suggester_version"] == "alias-suggest-1.0" and doc["truncated"] is False and "not that they are the same software" in doc["note"]
    foundation = f"{v1}_software_foundation"
    got = {(i["match_vendor"], i["match_product"], i["cpe_vendor"], i["cpe_product"]): i for i in items}
    assert set(got) == {(foundation, f"web_server_{tag}", v1, f"web_server_{tag}"), (foundation, f"web_server_{tag}", v2, f"web_server_{tag}"),
                        (v1, f"{v1}-agent-{tag}-3.1", v1, f"agent_{tag}")}, got
    same = got[(foundation, f"web_server_{tag}", v1, f"web_server_{tag}")]
    assert (same["basis"], same["components"], same["advisories_loaded"], same["ambiguous"]) == ("same_product_name", 2, 2, True)
    assert got[(foundation, f"web_server_{tag}", v2, f"web_server_{tag}")]["advisories_loaded"] == 1
    agent = got[(v1, f"{v1}-agent-{tag}-3.1", v1, f"agent_{tag}")]
    assert (agent["basis"], agent["ambiguous"], agent["components"]) == ("version_suffix_removed", False, 1)
    # Asking changed nothing: no alias, no new finding.
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM product_aliases") == 0
    before = len(tenant_a.get("/findings").json()["items"])
    # A person takes one suggestion: it becomes an alias, matches, and is no longer suggested.
    r = tenant_a.post("/product-aliases", {k: same[k] for k in ("match_vendor", "match_product", "cpe_vendor", "cpe_product")})
    assert r.status_code == 201 and r.json()["known_in_reference_data"] is True and r.json()["finding_matches"]["open"] >= 2
    assert len(tenant_a.get("/findings").json()["items"]) > before
    items, _ = mine()
    assert {(i["match_product"], i["cpe_product"]) for i in items} == {(f"{v1}-agent-{tag}-3.1", f"agent_{tag}")}
    # Another tenant has no such components, so it gets no such suggestion.
    assert mine(tenant_b)[0] == []
    # More names than one request reads is reported, not hidden.
    with tenant_a.conn() as c:
        assert suggest_aliases(c, max_names=2)["truncated"] is True
