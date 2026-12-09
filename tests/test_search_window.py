"""Text search on the asset and event lists reads a bounded number of rows per request, says when it stopped at the
bound, and can be continued, so a record outside the first window is neither scanned for at any cost nor reported absent."""
from apps.api import deps


def _walk(tenant, path, params):
    found, pages, cursor = [], 0, None
    while True:
        r = tenant.get(path, params={**params, **({"cursor": cursor} if cursor else {})}).json()
        pages += 1
        found += r["items"]
        cursor = r["next_cursor"]
        if not cursor:
            return found, pages, r
        assert pages < 200


def test_search_is_bounded_per_request_reported_and_continuable(tenant_a, monkeypatch):
    tenant_a.seed()
    whole_assets, _, last = _walk(tenant_a, "/assets", {"q": "demo"})
    whole_events, _, _ = _walk(tenant_a, "/events", {"q": "failure"})
    assert len(whole_assets) >= 3 and len(whole_events) >= 3 and last["search"] == {"window": deps.SEARCH_WINDOW, "complete": True}
    assert "search" not in tenant_a.get("/assets").json() and "search" not in tenant_a.get("/events").json()      # no text, no window
    oldest = tenant_a.get("/assets", params={"limit": 200}).json()["items"][-1]

    monkeypatch.setattr(deps, "SEARCH_WINDOW", 2)
    first = tenant_a.get("/assets", params={"q": oldest["external_id"]}).json()
    assert first["items"] == [] and first["next_cursor"] and first["search"]["complete"] is False       # not found yet, and it says so
    assert "Older records were not searched" in first["search"]["note"]
    found, pages, last = _walk(tenant_a, "/assets", {"q": oldest["external_id"]})
    assert [a["external_id"] for a in found] == [oldest["external_id"]] and pages > 1 and last["search"]["complete"] is True
    for path, q, whole in (("/assets", "demo", whole_assets), ("/events", "failure", whole_events)):
        got, pages, _ = _walk(tenant_a, path, {"q": q, "limit": 1})
        assert [x["id"] for x in got] == [x["id"] for x in whole] and pages >= len(whole)                # same records, same order
    none, _, last = _walk(tenant_a, "/events", {"q": "zzzzqqnomatch"})
    assert none == [] and last["search"]["complete"] is True and last["next_cursor"] is None             # absent only after the end


def test_search_window_keeps_other_tenants_out(tenant_a, tenant_b, monkeypatch):
    tenant_a.seed()
    monkeypatch.setattr(deps, "SEARCH_WINDOW", 3)
    found, _, _ = _walk(tenant_b, "/assets", {"q": "demo"})
    assert found == [] and _walk(tenant_b, "/events", {"q": "failure"})[0] == []
