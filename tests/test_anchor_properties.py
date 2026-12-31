"""Generated damage to an anchor file: the check never fails with an error and never passes a file that was changed.

An anchor file lives outside the database so that someone who can rewrite the audit log cannot also quietly rewrite the
record of what it held. The file itself can be damaged or edited. Each drawn case changes a four-anchor file in one place
(a field of a line replaced, a line removed, repeated, cut short or swapped with another, a line that is not an anchor
added) and runs the check with the key. One change is outside what the file can show, and the check says so in its note:
removing the latest anchor leaves a valid, shorter file.
"""
import json
import os

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from packages.core.anchors import BODY_FIELDS, anchor_path, verify_anchors, write_anchor
from packages.core.db import jdump
from tests.test_audit_anchors import KEY, _entries
from tests.test_document_properties import ODD

pytestmark = pytest.mark.security
_seen: dict = {}


@pytest.fixture
def anchored(tenant_a, tmp_path):
    """Once for all drawn cases: four anchors over a growing log, and one entry after the last."""
    for n in range(4):
        _entries(tenant_a, 3, start=3 * n)
        with tenant_a.conn() as c:
            assert write_anchor(c, tenant_a.id, tmp_path, KEY)["written"]
    _entries(tenant_a, 1, start=12)
    path = anchor_path(tmp_path, tenant_a.id)
    lines = path.read_text().splitlines()
    with tenant_a.conn() as c:
        whole = verify_anchors(c, tenant_a.id, tmp_path, KEY)
    assert len(lines) == 4 and whole["ok"] is True and whole["entries_after_latest"] == 1, whole
    _seen.clear()
    return tmp_path, path, lines


HUNT = int(os.environ.get("ACIP_ANCHOR_EXAMPLES", "0"))


@settings(max_examples=HUNT or 600, deadline=None, derandomize=not HUNT, suppress_health_check=list(HealthCheck), database=None)
@given(st.data())
def test_a_changed_anchor_file_is_never_a_pass(tenant_a, anchored, data):
    directory, path, original = anchored
    lines = list(original)
    how = data.draw(st.sampled_from(("field", "field", "field", "remove", "repeat", "cut", "swap", "junk", "remove latest")), label="change")
    at = data.draw(st.sampled_from(range(len(lines))), label="line")
    if how == "field":
        anchor = json.loads(lines[at])
        name = data.draw(st.sampled_from((*BODY_FIELDS, "sig")), label="field")
        anchor[name] = data.draw(st.one_of(ODD, st.sampled_from([json.loads(o)[name] for o in original])), label="value")
        lines[at] = jdump(anchor)                           # written as the anchor writer writes, so only the field differs
    elif how == "remove":
        del lines[data.draw(st.sampled_from(range(len(lines) - 1)), label="not the latest")]
    elif how == "repeat":
        lines.insert(at, lines[at])
    elif how == "cut":
        lines[at] = lines[at][:data.draw(st.sampled_from(range(1, len(lines[at]))), label="kept characters")]
    elif how == "swap":
        other = data.draw(st.sampled_from([i for i in range(len(lines)) if i != at]), label="other line")
        lines[at], lines[other] = lines[other], lines[at]
    elif how == "junk":
        lines.insert(at, data.draw(st.one_of(st.text(min_size=1, max_size=80).filter(lambda s: s.strip() and "\n" not in s and "\r" not in s),
                                             st.sampled_from(["{}", "[]", "null", "1", '{"seq": 1}', '"x"'])), label="added line"))
    else:
        del lines[-1]
    try:
        path.write_text("\n".join(lines) + "\n")
        with tenant_a.conn() as c:
            out = verify_anchors(c, tenant_a.id, directory, KEY)
    finally:
        path.write_text("\n".join(original) + "\n")
    _seen[how] = _seen.get(how, 0) + 1
    if how == "remove latest":
        # The one change a chained file cannot show. The answer is about the anchor before, and counts what it leaves uncovered.
        assert out["ok"] is True and out["anchors"] == 3 and out["latest"]["seq"] == json.loads(original[2])["seq"]
        assert out["entries_after_latest"] == 4, out
        return
    same = lines == original
    if same:                                                # the drawn value was the one already there
        _seen["unchanged"] = _seen.get("unchanged", 0) + 1
        assert out["ok"] is True
        return
    assert out["ok"] is False and out["problems"], (how, out)


def test_every_kind_of_change_was_drawn():
    if not _seen:
        pytest.skip("the generated test did not run in this session")
    # Distinct cases only are drawn, and some kinds have few: removing a line of a four-line file can be done three ways.
    assert all(_seen.get(k, 0) >= 3 for k in ("field", "remove", "repeat", "cut", "swap", "junk", "remove latest")), _seen
    assert sum(v for k, v in _seen.items() if k != "unchanged") >= 400 and _seen["field"] >= 200, _seen
