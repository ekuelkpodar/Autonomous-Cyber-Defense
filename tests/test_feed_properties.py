"""Generated damage to reference files: a reader refuses or sets aside what it cannot use, and what it accepts can be stored.

The reference readers (KEV, NVD, EPSS, ATT&CK, D3FEND, OSV, the framework file) run from scripts and the worker, not from a
request, so a failure there is a job that stops rather than a server error. Each drawn case damages a short copy of a bundled
file in one to three places and reads it the way a sync does: the dataset's description, every page, every record. A reader
may refuse the file or set a record aside by raising its own error; anything else it raises is a defect, and so is an
accepted row that PostgreSQL could not hold.
"""
import datetime as dt
import json
import os
import pathlib

import pytest
import yaml
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from packages.aigov import fwversions
from packages.connectors.base import RecordRejected
from packages.connectors.feeds import EpssConnector, KevConnector, NvdConnector, accept, described
from packages.connectors.mitre import AttackConnector, D3fendConnector
from packages.connectors.osv import OsvFileError, _records, normalize_osv
from packages.core import storable
from tests.test_ai_framework_versions import atlas_file
from tests.test_document_properties import _damage

pytestmark = pytest.mark.security

ROOT = pathlib.Path(__file__).parent.parent / "fixtures"
KEEP = 8                                                    # records kept from each list: a short copy, drawn many times
_seen: dict = {}


def _short(doc, depth=0):
    """The same document with every long list cut to its first records."""
    if isinstance(doc, list):
        return [_short(v, depth + 1) for v in doc[:KEEP]]
    return {k: _short(v, depth + 1) for k, v in doc.items()} if isinstance(doc, dict) else doc


def _file(path: str):
    return _short(json.loads((ROOT / path).read_text()))


def _sync(connector) -> list[dict]:
    """What ``sync_feed`` does with a connector before it writes anything."""
    connector.load()
    meta = described(connector)
    assert storable.problem({k: v for k, v in meta.items() if not isinstance(v, dt.date | dt.datetime)}) is None, meta
    rows, cursor = [], None
    while True:
        page, cursor = connector.fetch(cursor, 5)
        for record in page:
            try:
                rows.append(accept(connector, record))
            except RecordRejected:
                _seen["set aside"] = _seen.get("set aside", 0) + 1
        if cursor is None:
            return rows


def _osv(doc) -> list[dict]:
    rows = []
    for record in _records(json.dumps(doc).encode(), "the file"):
        try:
            rows.append(normalize_osv(record, synthetic=True))
        except RecordRejected:
            _seen["set aside"] = _seen.get("set aside", 0) + 1
    return rows


def _atlas(doc) -> list[dict]:
    parsed = fwversions.parse_atlas(yaml.safe_dump(doc, sort_keys=False).encode())
    return [parsed]


READERS = {
    "kev": (_file("public/kev/known_exploited_vulnerabilities.json"), lambda d: _sync(KevConnector(raw=json.dumps(d).encode()))),
    "nvd": (_file("public/nvd/nvd_cve_subset.json"), lambda d: _sync(NvdConnector(raw=json.dumps(d).encode()))),
    "epss": (_file("public/epss/epss_subset.json"), lambda d: _sync(EpssConnector(raw=json.dumps(d).encode()))),
    "attack": (_file("public/attack/enterprise_attack_subset.json"), lambda d: _sync(AttackConnector(raw=json.dumps(d).encode()))),
    "d3fend": (_file("public/d3fend/d3fend_attack_subset.json"), lambda d: _sync(D3fendConnector(raw=json.dumps(d).encode()))),
    "osv": (_file("synthetic/osv_advisories.json"), _osv),
    "atlas": (_short(yaml.safe_load(atlas_file())), _atlas),
}
REFUSALS = (RecordRejected, OsvFileError, fwversions.FrameworkFileError)


def _plain(row):
    """A row as the database driver would get it: dates and times stay, everything else must be plain JSON."""
    return json.loads(json.dumps(row, default=lambda v: v.isoformat() if isinstance(v, dt.date | dt.datetime) else (_ for _ in ()).throw(
        AssertionError(f"a value of type {type(v).__name__} in an accepted row"))))


def test_every_reader_accepts_its_own_short_copy():
    for name, (doc, read) in READERS.items():
        assert read(doc), name


# The suite draws the same 1,500 damaged files every time. ACIP_FEED_EXAMPLES=20000 draws that many at random (a hunt).
HUNT = int(os.environ.get("ACIP_FEED_EXAMPLES", "0"))


@settings(max_examples=HUNT or 1500, deadline=None, derandomize=not HUNT, suppress_health_check=list(HealthCheck), database=None)
@given(st.data())
def test_a_damaged_reference_file_is_refused_or_read_into_rows_that_can_be_stored(data):
    name = data.draw(st.sampled_from(sorted(READERS)), label="reader")
    doc, read = READERS[name]
    try:
        rows = read(_damage(doc, data))
    except REFUSALS:
        _seen["refused"] = _seen.get("refused", 0) + 1
        return
    _seen["read"] = _seen.get("read", 0) + 1
    for row in rows:
        assert storable.problem(_plain(row)) is None, (name, row)


def test_the_damaged_files_were_read_refused_and_set_aside():
    if not _seen:
        pytest.skip("the generated test did not run in this session")
    assert _seen.get("read", 0) >= 300 and _seen.get("refused", 0) >= 50 and _seen.get("set aside", 0) >= 100, _seen


def test_a_record_that_cannot_be_stored_is_set_aside_and_the_load_goes_on(tenant_a, tmp_path):
    """The named cases the generated test found, through the real load: before, each stopped the whole load with an error."""
    import uuid

    from packages.connectors.feeds import sync_feed
    from packages.connectors.osv import import_path
    from packages.core.db import rows
    from tests.test_alias_suggest import _nvd

    tag, n = "t" + uuid.uuid4().hex[:7], uuid.uuid4().int % 10**7
    good, nul, typed = (f"CVE-2093-{n:07d}{k}" for k in (1, 2, 3))
    doc = json.loads(_nvd([(cve, f"acipv{tag}", f"reader_{tag}") for cve in (good, nul, typed)]))
    doc["vulnerabilities"][1]["cve"]["descriptions"][0]["value"] = "text with \x00 inside"
    doc["vulnerabilities"][2]["cve"]["descriptions"][0]["value"] = ["a list, not text"]
    with tenant_a.conn() as c:
        out = sync_feed(c, tenant_a.id, NvdConnector(raw=json.dumps(doc).encode()))
        assert (out["status"], out["records"], out["quarantined"]) == ("loaded", 1, 2), out
        kept = rows(c, "SELECT reason, raw FROM quarantine WHERE kind = 'feed:nvd-cve' ORDER BY created_at")
        assert len(kept) == 2 and sorted(k["reason"] for k in kept) == ["'description' is not text", "record contains text or a number that cannot be stored"]
        assert {k["raw"]["cve"]["id"] for k in kept} == {nul, typed} and "\x00" not in json.dumps(kept[0]["raw"], ensure_ascii=False)
        assert [v["external_id"] for v in rows(c, "SELECT external_id FROM vulnerabilities WHERE external_id = ANY(:e)", e=[good, nul, typed])] == [good]

    def osv(vid, **extra):
        return {"id": vid, "summary": "test record", "modified": "2026-01-01T00:00:00Z",
                "affected": [{"package": {"ecosystem": "npm", "name": f"acip-test-{tag}"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}],
                **extra}
    bad_ranges = osv(f"TEST-{tag}-2")
    bad_ranges["affected"][0]["ranges"] = 1
    odd_type = osv(f"TEST-{tag}-4")
    odd_type["affected"][0]["ranges"][0]["type"] = ["SEMVER"]
    (tmp_path / "a.json").write_text(json.dumps({"vulns": [osv(f"TEST-{tag}-1"), bad_ranges, osv(f"TEST-{tag}-3", severity=3), odd_type]}))
    with tenant_a.conn() as c:
        rep = import_path(c, tmp_path / "a.json")
        assert (rep["status"], rep["records"]) == ("loaded", 2) and sum(rep["rejected"].values()) == 2, rep
        held = rows(c, "SELECT external_id, affected FROM vulnerabilities WHERE external_id LIKE :p ORDER BY external_id", p=f"TEST-{tag}-%")
        # An unreadable range type is skipped like any type this reader does not use: the record is kept without that range.
        assert [h["external_id"] for h in held] == [f"TEST-{tag}-1", f"TEST-{tag}-4"] and held[1]["affected"] == []
