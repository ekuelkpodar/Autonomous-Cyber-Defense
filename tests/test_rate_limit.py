"""The request limit: per caller and minute, by address for the signed intake, and its table forgets idle callers."""
import time

from fastapi.testclient import TestClient

from apps.api import main
from apps.api.settings import get_settings

SIGNED = "/api/v1/ai/events/signed-batches"


def limited_app(monkeypatch, per_minute: int):
    monkeypatch.setenv("ACIP_RATE_LIMIT_PER_MINUTE", str(per_minute))
    get_settings.cache_clear()
    try:
        return main.create_app()
    finally:
        monkeypatch.delenv("ACIP_RATE_LIMIT_PER_MINUTE")
        get_settings.cache_clear()


def test_a_caller_is_limited_per_minute_and_the_signed_intake_by_address_whatever_header_it_sends(monkeypatch, migrated_db):
    app = limited_app(monkeypatch, 5)
    with TestClient(app) as c:
        # The signed intake reads no Authorization header, so sending a new one each time buys no new allowance.
        codes = [c.post(SIGNED, content=b"{}", headers={"Authorization": f"Bearer made-up-{i:030d}"}).status_code for i in range(7)]
        assert codes == [401] * 5 + [429] * 2
        refused = c.post(SIGNED, content=b"{}")
        assert refused.status_code == 429 and refused.headers["Retry-After"] == "60" and refused.json()["error"]["code"] == "rate_limited"
        # Another route keeps its own allowance per caller, and that runs out too.
        same = {"Authorization": "Bearer " + "x" * 40}
        assert [c.get("/api/v1/ai/mode", headers=same).status_code for _ in range(6)] == [401] * 5 + [429]


def test_the_limit_table_forgets_callers_that_have_been_idle_for_a_minute(monkeypatch, migrated_db):
    app = limited_app(monkeypatch, 100)
    clock = [time.monotonic()]
    monkeypatch.setattr(main.time, "monotonic", lambda: clock[0])
    with TestClient(app) as c:
        for i in range(50):
            c.get("/api/v1/ai/mode", headers={"Authorization": f"Bearer caller-{i:030d}"})
        assert len(app.state.rate_hits) >= 50
        clock[0] += 130
        c.get("/api/v1/ai/mode", headers={"Authorization": "Bearer " + "y" * 40})
        assert len(app.state.rate_hits) == 1


def test_a_body_sent_in_pieces_without_a_length_is_cut_off_at_the_limit_on_every_route(tenant_a):
    limit = get_settings().max_request_bytes

    def pieces():
        for _ in range(limit // 65_536 + 40):
            yield b"x" * 65_536

    h = tenant_a.h("analyst")
    for path, ctype in (("/imports/events", "application/json"), ("/imports/assets", "application/json"), ("/imports/sbom?asset=a", "application/json"),
                        ("/imports/telemetry", "application/json"), ("/ai/decisions", "application/json")):
        r = tenant_a.client.post("/api/v1" + path, content=pieces(), headers={**h, "content-type": ctype})
        assert r.status_code == 413 and r.json()["error"]["code"] == "payload_too_large", (path, r.status_code)
    # A body of ordinary size, sent in pieces, is still read.
    small = tenant_a.client.post("/api/v1/imports/events", content=iter([b'{"eve', b'nts": []}']), headers={**h, "content-type": "application/json"})
    assert small.status_code in (201, 422)
