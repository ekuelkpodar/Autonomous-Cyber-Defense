"""Release-gate tooling: the dependency licence gate, and the SBOM parser against generated SBOMs."""
import json
from pathlib import Path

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
    props = {x["name"]: x["value"] for x in doc["metadata"]["properties"]}
    assert "no OS packages" in props["acip:coverage"] and "not a vulnerability scan" in props["acip:coverage"]
    assert "acip:os-packages-sha256" not in props and len(props["acip:dockerfile-sha256"]) == 64
    names = {c["purl"].split("@")[0] for c in doc["components"]}
    assert {"pkg:pypi/fastapi", "pkg:pypi/sqlalchemy", "pkg:pypi/pyyaml", "pkg:npm/react", "pkg:npm/vite"} <= names
    assert any(c["purl"].startswith("pkg:npm/%40") for c in doc["components"])          # scoped names are encoded
    react = next(c for c in doc["components"] if c["name"] == "react")
    vite = next(c for c in doc["components"] if c["name"] == "vite")
    assert react["scope"] == "required" and vite["scope"] == "excluded" and len(react["hashes"][0]["content"]) == 128
    assert all(c["licenses"] for c in doc["components"] if c["type"] == "library")
    # Base images are listed by the digest the Dockerfile pins; only the last stage ships.
    images = {c["name"]: c for c in doc["components"] if c["type"] == "container"}
    assert set(images) == {"node", "python"} and images["python"]["scope"] == "required" and images["node"]["scope"] == "excluded"
    assert all(i["version"].startswith("sha256:") and i["purl"].startswith(f"pkg:docker/library/{n}@sha256%3A") for n, i in images.items())
    # The platform's own importer accepts every component of it: nothing is quarantined.
    parsed = parse_cyclonedx(doc)
    assert parsed["rejected"] == [] and len(parsed["components"]) == len(doc["components"]) and parsed["meta"]["subject"] == "acip"


OS_LISTING = "#os debian 13\n" + "\n".join("\t".join(r) for r in (
    ("libc6", "2.41-12", "amd64", "glibc", "ii "), ("bash", "5.2.37-2+b10", "amd64", "bash", "ii "),
    ("libstdc++6", "14.2.0-19", "amd64", "gcc-14", "ii "), ("removed-pkg", "1.0", "all", "removed-pkg", "rc "),
    ("tzdata", "2026a-0+deb13u1", "all", "tzdata", "ii "))) + "\n"


def test_sbom_lists_os_packages_of_a_built_image_when_given_them(tmp_path, capsys):
    from packages.connectors.sbom import parse_cyclonedx, parse_purl
    from scripts import build_sbom
    distro, comps = build_sbom.os_packages(OS_LISTING)
    assert distro == "debian 13" and [c["name"] for c in comps] == ["libc6", "bash", "libstdc++6", "tzdata"]   # 'rc' is not installed
    libc = comps[0]
    assert libc["purl"] == "pkg:deb/debian/libc6@2.41-12?arch=amd64&distro=debian-13"
    assert libc["properties"] == [{"name": "acip:source-package", "value": "glibc"}] and "properties" not in comps[1]
    assert parse_purl(comps[2]["purl"])["name"] == "libstdc++6" and parse_purl(comps[1]["purl"])["version"] == "5.2.37-2+b10"
    listing, out = tmp_path / "os.tsv", tmp_path / "sbom.cdx.json"
    listing.write_text(OS_LISTING)
    assert build_sbom.main(["-o", str(out), "--os-packages", str(listing)]) == 0
    doc = json.loads(out.read_text())
    props = {x["name"]: x["value"] for x in doc["metadata"]["properties"]}
    assert "4 OS packages of one built image (debian 13)" in props["acip:coverage"] and len(props["acip:os-packages-sha256"]) == 64
    assert doc == build_sbom.build(os_listing=OS_LISTING)                                   # deterministic
    assert doc["serialNumber"] == build_sbom.build()["serialNumber"]                         # the serial names the lockfiles
    assert parse_cyclonedx(doc)["rejected"] == []
    # Input that is not a package list writes nothing and fails.
    capsys.readouterr()
    for bad in ("", "libc6\t2.41\tamd64\tglibc\tii \n", "#os debian 13\n", "#os debian 13\nlibc6 2.41 amd64\n",
                "#os debian; rm 13\nlibc6\t2.41\tamd64\tglibc\tii \n", "#os debian 13\nBad Name\t1\tamd64\tx\tii \n"):
        listing.write_text(bad)
        out.unlink(missing_ok=True)
        assert build_sbom.main(["-o", str(out), "--os-packages", str(listing)]) == 1 and not out.exists()
    assert build_sbom.main(["-o", str(out), "--os-packages", str(tmp_path / "missing.tsv")]) == 1
    assert "error:" in capsys.readouterr().err


def test_every_container_image_is_pinned_by_digest():
    """A tag can be repointed; a digest cannot. Covers the Dockerfile, Compose files, CI services and the Makefile."""
    import re
    root = Path(__file__).resolve().parents[1]
    files = [root / "infra/Dockerfile", root / "Makefile", *sorted((root / "infra").glob("*.yml")),
             *sorted((root / ".github/workflows").glob("*.yml"))]
    ref = re.compile(r"(?:^\s*FROM\s+(?:--platform=\S+\s+)?|^\s*image:\s*|docker run .*?\s)((?:[a-z0-9.\-]+/)*[a-z0-9.\-]+:[A-Za-z0-9._\-]+(?:@sha256:[0-9a-f]{64})?)(?:\s+AS\s+\S+)?\s*$", re.M | re.I)
    found = [(f.name, m.group(1)) for f in files for m in ref.finditer(f.read_text())]
    assert len(found) >= 8, found                       # two build stages, three Compose services, two CI services, one make target
    unpinned = [x for x in found if "@sha256:" not in x[1]]
    assert unpinned == [], unpinned
    # One digest per image everywhere, so local, Compose and CI run the same bytes.
    by_image: dict[str, set[str]] = {}
    for _, r in found:
        by_image.setdefault(r.split("@")[0], set()).add(r.split("@")[1])
    assert all(len(d) == 1 for d in by_image.values()), by_image
