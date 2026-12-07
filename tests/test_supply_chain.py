"""Release-gate tooling: the dependency licence gate, and the SBOM parser against generated SBOMs."""
import json

import pytest

from scripts import check_licenses as lic


@pytest.mark.parametrize(("declared", "verdict", "family"), [
    ("MIT", "allow", "MIT"), ("Apache-2.0", "allow", "Apache"), ("BSD-3-Clause", "allow", "BSD"), ("ISC", "allow", "ISC"),
    ("Apache Software License; BSD License", "allow", "Apache"), ("MIT OR Apache-2.0", "allow", "MIT"),
    ("PSF-2.0", "allow", "PSF"), ("0BSD", "allow", "BSD"), ("(MIT OR CC0-1.0)", "allow", "MIT"),
    ("LGPL-3.0-only", "weak-copyleft", "LGPL"), ("GNU Lesser General Public License v3 (LGPLv3)", "weak-copyleft", "LGPL"),
    ("MPL-2.0", "weak-copyleft", "MPL"),
    ("GPL-3.0-or-later", "deny", "GPL"), ("GNU General Public License v2 (GPLv2)", "deny", "GPL"),
    ("AGPL-3.0", "deny", "AGPL"), ("GNU Affero General Public License v3", "deny", "AGPL"),
    ("SSPL-1.0", "deny", "SSPL"), ("BUSL-1.1", "deny", "BUSL"), ("MIT with Commons Clause", "deny", "Commons Clause"),
    ("UNLICENSED", "deny", "proprietary"), ("MIT AND GPL-2.0", "deny", "GPL"),
    ("MIT OR GPL-2.0", "allow", "MIT"),                       # a choice that includes a permissive option
    ("", "unknown", ""), (None, "unknown", ""), ("UNKNOWN", "unknown", ""), ("see LICENSE file", "unknown", ""),
])
def test_licence_classification(declared, verdict, family):
    assert lic.classify(declared) == (verdict, family)


def test_licence_gate_passes_for_this_repository_and_fails_closed(tmp_path, monkeypatch, capsys):
    out = tmp_path / "licences.json"
    assert lic.main(["--json", str(out)]) == 0
    inventory = json.loads(out.read_text())
    assert {p["ecosystem"] for p in inventory} == {"python", "npm"} and len(inventory) > 100
    assert all(p["verdict"] in ("allow", "weak-copyleft") for p in inventory)
    assert {p["name"] for p in inventory if p["verdict"] == "weak-copyleft"} >= {"psycopg"}
    # A denied licence, an undeclared one and a package that is not installed each fail the gate.
    lock = tmp_path / "package-lock.json"
    lock.write_text(json.dumps({"packages": {"": {"license": "GPL-3.0"}, "node_modules/bad": {"version": "1", "license": "AGPL-3.0"},
                                             "node_modules/@scope/silent": {"version": "2"},
                                             "node_modules/fine": {"version": "3", "license": "MIT", "dev": True}}}))
    pkgs = lic.npm_packages(lock)
    assert [(p["name"], p["verdict"]) for p in pkgs] == [("@scope/silent", "unknown"), ("bad", "deny"), ("fine", "allow")]
    assert [p["name"] for p in lic.evaluate(pkgs)] == ["@scope/silent", "bad"]
    req = tmp_path / "requirements.lock"
    req.write_text("definitely-not-installed-pkg==1.0 \\\n    --hash=sha256:00\n# comment\n")
    missing = lic.python_packages(req)
    assert [(p["name"], p["verdict"], p["note"]) for p in missing] == [("definitely-not-installed-pkg", "unknown", "not installed")]
    # A hand-reviewed entry resolves an undeclared licence, and is itself classified.
    monkeypatch.setitem(lic.REVIEWED, "@scope/silent", ("MIT", "LICENSE file in the package, checked 2026-12-07"))
    monkeypatch.setitem(lic.REVIEWED, "definitely-not-installed-pkg", ("GPL-3.0", "upstream repository"))
    assert [p["name"] for p in lic.evaluate(lic.npm_packages(lock))] == ["bad"]
    assert [p["verdict"] for p in lic.evaluate(lic.python_packages(req))] == ["deny"]


def test_repository_sbom_is_deterministic_and_readable_by_the_platform_parser(tmp_path):
    from packages.connectors.sbom import parse_cyclonedx
    from scripts import build_sbom
    out = tmp_path / "sbom.cdx.json"
    assert build_sbom.main(["-o", str(out)]) == 0
    doc = json.loads(out.read_text())
    assert doc == build_sbom.build() and doc["specVersion"] == "1.5" and doc["serialNumber"].startswith("urn:uuid:")
    assert "no base image" in doc["metadata"]["properties"][1]["value"]
    names = {c["purl"].split("@")[0] for c in doc["components"]}
    assert {"pkg:pypi/fastapi", "pkg:pypi/sqlalchemy", "pkg:pypi/pyyaml", "pkg:npm/react", "pkg:npm/vite"} <= names
    assert any(c["purl"].startswith("pkg:npm/%40") for c in doc["components"])          # scoped names are encoded
    react = next(c for c in doc["components"] if c["name"] == "react")
    vite = next(c for c in doc["components"] if c["name"] == "vite")
    assert react["scope"] == "required" and vite["scope"] == "excluded" and len(react["hashes"][0]["content"]) == 128
    assert all(c["licenses"] for c in doc["components"])
    # The platform's own importer accepts every component of it: nothing is quarantined.
    parsed = parse_cyclonedx(doc)
    assert parsed["rejected"] == [] and len(parsed["components"]) == len(doc["components"]) and parsed["meta"]["subject"] == "acip"
