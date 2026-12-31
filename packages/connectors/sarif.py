"""Reader for a SARIF 2.1.0 file an operator exported from a repository pipeline (capability 031). Pure: no fetch, no storage.

Only an allow-list of metadata is read from each result: the rule identifier, the level, the path and line of the first
location, and whether the result carries a suppression. Message text, code snippets, code flows, fixes, fingerprints and
properties are never read, so no source code enters the platform. Every result is accounted for as stored, skipped (with
the reason) or rejected (with the reason); nothing is dropped silently, and a file above a limit is refused, not cut.
"""
import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

from packages.core import storable

PARSER_VERSION = "sarif-1.0"
MAX_RESULTS = 20_000
MAX_RUNS = 20
LEVELS = ("error", "warning", "note", "none")
# SARIF: a result whose kind is not "fail" reports no problem. They are counted, not stored.
NOT_A_FINDING = ("pass", "notApplicable", "informational", "open", "review")
REASONS_SHOWN = 20
REPEAT = "repeat of a result at the same rule, file and line"


class SarifError(Exception):
    """The document cannot be read as SARIF 2.1.0 at all, or is above a limit."""


@dataclass
class Run:
    tool: str
    tool_version: str | None
    findings: list[dict[str, Any]] = field(default_factory=list)
    results_total: int = 0
    skipped: dict[str, int] = field(default_factory=dict)
    rejected: list[dict[str, Any]] = field(default_factory=list)


def _text(v: Any, limit: int) -> str | None:
    if not isinstance(v, str) or not v.strip() or len(v) > limit or storable.problem(v):
        return None
    return v.strip()


def _result(r: Any) -> tuple[str, Any]:
    """('stored', finding) | ('skipped', reason) | ('rejected', reason)."""
    if not isinstance(r, dict):
        return "rejected", "result is not an object"
    kind = r.get("kind", "fail")
    if kind in NOT_A_FINDING:
        return "skipped", f"kind {kind}: not a reported problem"
    if kind != "fail":
        return "rejected", "unknown kind"
    rule = r.get("ruleId")
    if rule is None and isinstance(r.get("rule"), dict):
        rule = r["rule"].get("id")
    rule = _text(rule, 200)
    if rule is None:
        return "rejected", "no usable rule identifier"
    level = r.get("level", "warning")
    if level not in LEVELS:
        return "rejected", "unknown level"
    locations = r.get("locations")
    first = locations[0] if isinstance(locations, list) and locations and isinstance(locations[0], dict) else {}
    physical = first.get("physicalLocation") if isinstance(first.get("physicalLocation"), dict) else {}
    artifact = physical.get("artifactLocation") if isinstance(physical.get("artifactLocation"), dict) else {}
    path = _text(artifact.get("uri"), 1000)
    if path is None:
        return "rejected", "no usable file location"
    region = physical.get("region") if isinstance(physical.get("region"), dict) else {}
    line = region.get("startLine")
    if line is not None and (isinstance(line, bool) or not isinstance(line, int) or not 1 <= line <= 2_000_000_000):
        return "rejected", "start line is not a positive whole number"
    suppressions = r.get("suppressions")
    return "stored", {"rule_id": rule, "level": level, "path": path, "line": line,
                      "suppressed": isinstance(suppressions, list) and len(suppressions) > 0}


def parse(content: str) -> tuple[str, list[Run]]:
    """The file's SHA-256 and one ``Run`` per SARIF run."""
    digest = hashlib.sha256(content.encode("utf-8", "surrogatepass")).hexdigest()
    try:
        doc = json.loads(content)
    except (ValueError, RecursionError) as e:
        raise SarifError("The file is not JSON.") from e
    if not isinstance(doc, dict) or doc.get("version") != "2.1.0" or not isinstance(doc.get("runs"), list):
        raise SarifError("Not a SARIF 2.1.0 document: 'version' must be \"2.1.0\" and 'runs' a list.")
    if not 1 <= len(doc["runs"]) <= MAX_RUNS:
        raise SarifError(f"The file holds {len(doc['runs'])} runs; between 1 and {MAX_RUNS} are read.")
    runs: list[Run] = []
    total = 0
    for raw in doc["runs"]:
        driver = raw.get("tool", {}).get("driver") if isinstance(raw, dict) and isinstance(raw.get("tool"), dict) else None
        tool = _text(driver.get("name"), 200) if isinstance(driver, dict) else None
        if tool is None:
            raise SarifError("A run names no tool (tool.driver.name).")
        version = _text(driver.get("semanticVersion") or driver.get("version"), 100)
        results = raw.get("results", [])
        if not isinstance(results, list):
            raise SarifError("A run's 'results' is not a list.")
        total += len(results)
        if total > MAX_RESULTS:
            raise SarifError(f"The file holds more than {MAX_RESULTS} results; it is refused, not read in part.")
        run = Run(tool=tool, tool_version=version, results_total=len(results))
        seen: set[tuple[Any, ...]] = set()
        for index, r in enumerate(results):
            outcome, value = _result(r)
            if outcome == "stored":
                key = (value["rule_id"], value["path"], value["line"])
                if key in seen:
                    run.skipped[REPEAT] = run.skipped.get(REPEAT, 0) + 1
                    continue
                seen.add(key)
                run.findings.append(value)
            elif outcome == "skipped":
                run.skipped[value] = run.skipped.get(value, 0) + 1
            else:
                run.rejected.append({"index": index, "reason": value})
        if any(r.tool == run.tool for r in runs):
            raise SarifError("Two runs name the same tool; export one run per tool.")
        runs.append(run)
    return digest, runs
