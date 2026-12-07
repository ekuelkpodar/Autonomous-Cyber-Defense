"""Build catalog/capabilities.json and catalog/tools.json from the specification tables.

The spec documents are the source for names, phases and acceptance text; status comes only from
catalog/capability_status.yaml. Run: python scripts/build_catalog.py
"""
import json
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
DOMAINS = [(10, "Security operations and threat intelligence"), (15, "Detection analytics"),
           (20, "Network security"), (25, "Endpoint security"), (30, "Cloud security"),
           (35, "Application security"), (40, "Vulnerability and exposure management"),
           (45, "Identity security"), (50, "Data security and privacy"), (55, "AI and agent security"),
           (65, "OT, embedded and edge security"), (70, "Supply chain security"),
           (75, "Incident response and forensics"), (80, "Resilience and recovery"),
           (85, "Governance, risk and compliance"), (90, "Security validation"),
           (95, "Adaptive defense (research)"), (100, "Knowledge, reasoning and decision support")]
PHASE_CLASS = {"P1": "R2", "P2": "R2", "P3": "R1", "P4": "R1"}


def capabilities() -> dict:
    text = (ROOT / "docs/spec/platform-implementation-spec.md").read_text()
    status = yaml.safe_load((ROOT / "catalog/capability_status.yaml").read_text())
    items = []
    for m in re.finditer(r"^\| (\d{3}) \| (.+?) \| (P[1-4]) \| (.+?) \|$", text, re.M):
        cid, name, phase, acceptance = m.groups()
        ov = status["overrides"].get(cid, {})
        items.append({
            "id": cid, "name": name, "phase": phase,
            "domain": next(d for limit, d in DOMAINS if int(cid) <= limit),
            "owner": ov.get("owner", status["defaults"]["owner"]),
            "status": ov.get("status", status["defaults"]["status"]),
            "policy_class": ov.get("policy_class", PHASE_CLASS[phase]),
            "inputs": ov.get("inputs", []), "outputs": ov.get("outputs", []),
            "dependencies": ov.get("dependencies", []),
            "acceptance_criterion": acceptance,
            "acceptance_tests": ov.get("tests", []),
            "implementation": ov.get("implementation", []),
            "limitations": ov.get("limitations", ""),
        })
    assert len(items) == 100, len(items)
    return {"schema_version": "1.0",
            "note": "Proposed product taxonomy, not an official standard. 'planned' is not 'implemented'. "
                    "'fixture-only' means tested with synthetic fixtures or bundled public snapshots only.",
            "status_values": ["planned", "fixture-only", "integrated read-only", "validated", "operationally approved"],
            "items": items}


TOOL_OVERRIDES = {
    31: {"integration_status": "fixture-tested", "kind": "data source", "integration_mode": "public catalog import",
         "notes": "Bundled public snapshot retrieved 2026-12-06; see fixtures/public/kev/SNAPSHOT.json."},
    88: {"integration_status": "fixture-tested", "kind": "data source", "integration_mode": "public API import",
         "notes": "Bundled SUBSET of 14 public CVE records retrieved 2026-12-06; see fixtures/public/nvd/SNAPSHOT.json. "
                  "Uses data from the NVD API but is not endorsed or certified by the NVD."},
    71: {"integration_status": "fixture-tested", "kind": "data source", "integration_mode": "public STIX import",
         "notes": "Bundled SUBSET of 11 Enterprise ATT&CK v20.1 techniques retrieved 2026-12-07 from the official "
                  "TAXII server; see fixtures/public/attack/SNAPSHOT.json."},
    72: {"integration_status": "fixture-tested", "kind": "data source", "integration_mode": "public API import",
         "notes": "Bundled derived SUBSET of D3FEND 1.6.0 countermeasure mappings for the same 11 techniques, "
                  "retrieved 2026-12-07; see fixtures/public/d3fend/SNAPSHOT.json."},
    96: {"notes": "Not adopted: policy is a deterministic Python engine by owner decision (ADR 0003)."},
    80: {"integration_status": "fixture-tested", "kind": "graph database", "integration_mode": "rebuildable projection store",
         "notes": "Neo4j 5.26 Community holds the tenant-scoped graph projection (ADR 0002). Tested with synthetic tenants only."},
}
PRIORITY = {"CISA KEV": 1, "MITRE ATT&CK": 2, "MITRE D3FEND": 3, "Neo4j": 4, "OpenCTI": 5, "MISP": 6, "Malcolm": 7,
            "Wazuh": 8, "Suricata": 9, "Velociraptor": 10, "CSET": 11, "Apache NiFi": 12, "Ghidra": 13,
            "WALKOFF": 14, "Open Policy Agent": 15}


def tools() -> dict:
    text = (ROOT / "docs/spec/intelligence-brief-and-tool-catalog.md").read_text()
    items, group = [], None
    for line in text.splitlines():
        if line.startswith("### "):
            group = line[4:].strip()
        m = re.match(r"^\| (\d{1,3}) \| (.+?) \| (.+?) \| ([AGI]) \|$", line)
        if m:
            n, name, purpose, ev = m.groups()
            prio = next((p for k, p in PRIORITY.items() if k == name or (k == "CISA KEV" and "(KEV)" in name)), None)
            item = {"number": int(n), "name": name, "group": group, "purpose": purpose,
                    "evidence_class": ev, "evidence_class_status": "provisional - not independently re-audited",
                    "kind": "unclassified", "source_url": None, "license": None, "maintenance_status": "unverified",
                    "access_requirements": None, "integration_mode": None, "integration_status": "planned",
                    "priority": prio, "last_verified": None, "notes": ""}
            item.update(TOOL_OVERRIDES.get(int(n), {}))
            items.append(item)
    assert len(items) == 100, len(items)
    return {"schema_version": "1.0",
            "note": "Research inventory, not a usage ranking and not proof of agency deployment or procurement. "
                    "Evidence classes: A = publicly associated with an agency; G = broader government ecosystem; "
                    "I = industry technology with agency deployment unverified. source_url, license and "
                    "maintenance status are unset until verified against a primary source.",
            "status_values": ["planned", "fixture-tested", "live-validated"], "items": items}


def matrix(caps: dict, tls: dict) -> str:
    counts: dict[str, int] = {}
    for c in caps["items"]:
        counts[c["status"]] = counts.get(c["status"], 0) + 1
    out = ["# Capability matrix", "",
           "Generated by `scripts/build_catalog.py` from the specification tables and "
           "`catalog/capability_status.yaml`. Do not edit by hand.", "", caps["note"], "",
           "Totals: " + ", ".join(f"**{n} {k}**" for k, n in sorted(counts.items())) + ".", "",
           "## Implemented (fixture-only) capabilities", "",
           "| ID | Capability | Spec phase | Tests | Implementation | Known limitations |", "|---|---|---|---|---|---|"]
    for c in caps["items"]:
        if c["status"] != "planned":
            out.append(f"| {c['id']} | {c['name']} | {c['phase']} | {', '.join(c['acceptance_tests'])} | "
                       f"{', '.join('`' + i + '`' for i in c['implementation'])} | {c['limitations'] or '-'} |")
    out += ["", "## All 100 capabilities", "", "| ID | Capability | Domain | Phase | Status | Acceptance criterion |",
            "|---|---|---|---|---|---|"]
    out += [f"| {c['id']} | {c['name']} | {c['domain']} | {c['phase']} | {c['status']} | {c['acceptance_criterion']} |"
            for c in caps["items"]]
    out += ["", "## Tool and resource registry (100 items)", "", tls["note"], "",
            "| # | Tool / resource | Group | Evidence class (provisional) | Integration status | Priority | Notes |",
            "|---:|---|---|---|---|---|---|"]
    out += [f"| {t['number']} | {t['name']} | {t['group']} | {t['evidence_class']} | {t['integration_status']} | "
            f"{t['priority'] or '-'} | {t['notes'] or '-'} |" for t in tls["items"]]
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    (ROOT / "docs/capability-matrix.md").write_text(matrix(capabilities(), tools()))
    for name, data in (("capabilities.json", capabilities()), ("tools.json", tools())):
        (ROOT / "catalog" / name).write_text(json.dumps(data, indent=1) + "\n")
        print(name, len(data["items"]))
