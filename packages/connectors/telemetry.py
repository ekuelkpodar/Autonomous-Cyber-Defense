"""Offline parsers for three telemetry formats: Suricata EVE alerts, Zeek notices and Wazuh alerts.

Each parser turns the text of a file an operator exported into normalized events (schema 1.0) and
hands them to the ordinary event import, which deduplicates, quarantines and runs detection. Nothing
here connects to a sensor, a manager or any network address. The parsers are written from each tool's
published format and tested on synthetic files only; no file from a real deployment has been read.

Three rules hold for every format:

* An event needs an asset. The tool reports addresses or agent names, so the operator supplies a map
  from those to asset identifiers. A record with no mapped key is rejected and counted, never guessed.
* Only a fixed list of fields is kept. Raw log lines, payloads and packet data are not stored.
* The file is data. Nothing in it is interpreted as an instruction or a query.
"""
import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from packages.core import storable

PARSER_VERSION = "telemetry-parsers-1.0"
MAX_LINES = 20_000
MAX_LINE_CHARS = 20_000
MAX_REJECTIONS_REPORTED = 50
_TEXT = 500


class FileTooLarge(Exception):
    def __init__(self, lines: int):
        super().__init__(f"{lines} lines")
        self.lines = lines


@dataclass
class Parsed:
    events: list[dict[str, Any]] = field(default_factory=list)
    rejected: list[dict[str, Any]] = field(default_factory=list)       # {"line": n, "reason": "..."}
    skipped: dict[str, int] = field(default_factory=dict)              # records that are not security events, by reason
    lines: int = 0

    def reject(self, line: int, reason: str) -> None:
        self.rejected.append({"line": line, "reason": reason})

    def skip(self, reason: str) -> None:
        self.skipped[reason] = self.skipped.get(reason, 0) + 1

    def summary(self) -> dict[str, Any]:
        return {"lines": self.lines, "parsed": len(self.events), "rejected": len(self.rejected),
                "rejected_sample": self.rejected[:MAX_REJECTIONS_REPORTED],
                "rejected_sample_truncated": len(self.rejected) > MAX_REJECTIONS_REPORTED,
                "skipped": dict(sorted(self.skipped.items())), "skipped_total": sum(self.skipped.values())}


class Reject(Exception):
    """A record that cannot become an event; the message is the reason shown to the operator."""


def _text(v: Any, limit: int = _TEXT) -> str | None:
    return None if v is None else str(v)[:limit]


def _digest(line: str) -> str:
    return hashlib.sha256(line.encode()).hexdigest()[:32]


def _iso(value: Any) -> str:
    """An ISO 8601 timestamp, with the '+0000' offset form the tools write, as UTC."""
    if not isinstance(value, str) or not value:
        raise Reject("no timestamp")
    s = value.strip().replace("Z", "+00:00")
    if len(s) > 5 and s[-5] in "+-" and s[-3] != ":":
        s = s[:-2] + ":" + s[-2:]
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        raise Reject("timestamp is not ISO 8601") from None
    if dt.tzinfo is None:
        raise Reject("timestamp has no time zone")
    try:
        return dt.astimezone(UTC).isoformat()
    except OverflowError:
        raise Reject("timestamp is out of range") from None


def _epoch(value: Any) -> str:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise Reject("ts is not a number of seconds")
    try:
        return datetime.fromtimestamp(float(value), UTC).isoformat()
    except (OverflowError, OSError, ValueError):
        raise Reject("ts is out of range") from None


def _asset(asset_map: dict[str, str], *keys: Any) -> str:
    tried = [str(k) for k in keys if k not in (None, "")]
    for k in tried:
        if k in asset_map:
            return asset_map[k]
    raise Reject("no asset mapped for " + (" or ".join(tried[:3]) if tried else "a record without an address or agent"))


def _plain(v: Any) -> bool:
    return isinstance(v, str | int | float | bool) and not (isinstance(v, int) and not isinstance(v, bool) and abs(v) > 2**63)


def _kept(pairs: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in pairs.items() if v not in (None, "", [])}


# ---- Suricata EVE JSON, event_type "alert" -------------------------------------------------------
SURICATA_SEVERITY = {1: "high", 2: "medium", 3: "low"}


def suricata_eve(rec: dict[str, Any], line: str, asset_map: dict[str, str]) -> dict[str, Any] | str:
    if rec.get("event_type") != "alert":
        return f"event_type {_text(rec.get('event_type'), 40)}"
    alert = rec.get("alert")
    if not isinstance(alert, dict) or alert.get("signature_id") is None:
        raise Reject("alert record without alert.signature_id")
    observed = _iso(rec.get("timestamp"))
    sev = alert.get("severity")
    return {
        "event_id": f"suricata:{rec.get('flow_id', _digest(line))}:{alert['signature_id']}:{observed}",
        "source": "suricata-eve", "observed_at": observed, "event_class": "network", "outcome": _text(alert.get("action"), 100),
        "asset_external_id": _asset(asset_map, rec.get("dest_ip"), rec.get("src_ip"), rec.get("host")),
        # The severity is the rule's priority (1 to 255). Reading 1 as the most severe follows Suricata's
        # shipped classification, not a statement in its format reference; the number is kept as tool_severity.
        "severity": SURICATA_SEVERITY.get(sev if isinstance(sev, int) else -1, "low"),
        "attributes": _kept({"signature_id": alert.get("signature_id"), "signature": _text(alert.get("signature")),
                             "category": _text(alert.get("category")), "gid": alert.get("gid"), "rev": alert.get("rev"),
                             "tool_severity": sev, "src_ip": _text(rec.get("src_ip"), 64), "src_port": rec.get("src_port"),
                             "dest_ip": _text(rec.get("dest_ip"), 64), "dest_port": rec.get("dest_port"),
                             "proto": _text(rec.get("proto"), 20), "sensor": _text(rec.get("host"), 100)}),
    }


# ---- Zeek notice.log as JSON ---------------------------------------------------------------------
def zeek_notice(rec: dict[str, Any], line: str, asset_map: dict[str, str]) -> dict[str, Any] | str:
    if not rec.get("note"):
        raise Reject("record without note: not a notice.log line")
    # Zeek writes ts as epoch seconds by default and as ISO 8601 when json_timestamps is set so.
    ts = rec.get("ts")
    observed = _iso(ts) if isinstance(ts, str) else _epoch(ts)
    return {
        "event_id": f"zeek-notice:{_digest(line)}",
        "source": "zeek-notice", "observed_at": observed, "event_class": "network", "outcome": None,
        "asset_external_id": _asset(asset_map, rec.get("dst"), rec.get("id.resp_h"), rec.get("src"), rec.get("id.orig_h")),
        # A Zeek notice carries no severity. "low" is this platform's choice, not Zeek's judgement.
        "severity": "low",
        "attributes": _kept({"note": _text(rec.get("note"), 200), "msg": _text(rec.get("msg")), "sub": _text(rec.get("sub")),
                             "uid": _text(rec.get("uid"), 64), "src": _text(rec.get("src") or rec.get("id.orig_h"), 64),
                             "dst": _text(rec.get("dst") or rec.get("id.resp_h"), 64),
                             "port": rec.get("p") if rec.get("p") is not None else rec.get("id.resp_p"),
                             "proto": _text(rec.get("proto"), 20), "peer": _text(rec.get("peer_descr"), 100)}),
    }


# ---- Wazuh alerts.json ---------------------------------------------------------------------------
def wazuh_severity(level: Any) -> str:
    """Wazuh rule levels run from 0 to 16. The bands are this platform's choice; the level is kept with the event."""
    if isinstance(level, bool) or not isinstance(level, int) or not 0 <= level <= 16:
        raise Reject("rule.level is not a whole number from 0 to 16")
    return "info" if level <= 3 else "low" if level <= 6 else "medium" if level <= 11 else "high" if level <= 14 else "critical"


def wazuh_alert(rec: dict[str, Any], line: str, asset_map: dict[str, str]) -> dict[str, Any] | str:
    rule, agent, data = rec.get("rule"), rec.get("agent") or {}, rec.get("data") or {}
    if not isinstance(rule, dict) or rule.get("id") is None:
        raise Reject("record without rule.id: not an alerts.json line")
    if not isinstance(agent, dict) or not isinstance(data, dict):
        raise Reject("agent or data is not an object")
    groups = [str(g)[:100] for g in rule.get("groups") or [] if isinstance(g, str | int)][:30]
    if "authentication_failed" in groups or "authentication_failures" in groups:
        cls, outcome = "authentication", "failure"
    elif "authentication_success" in groups:
        cls, outcome = "authentication", "success"
    elif "syscheck" in groups:
        cls, outcome = "file", None
    else:
        cls, outcome = "other", None
    return {
        "event_id": f"wazuh:{_text(rec.get('id'), 100) or _digest(line)}",
        "source": "wazuh-alerts", "observed_at": _iso(rec.get("timestamp")), "event_class": cls, "outcome": outcome,
        "asset_external_id": _asset(asset_map, agent.get("name"), agent.get("ip"), agent.get("id")),
        "severity": wazuh_severity(rule.get("level")),
        "attributes": _kept({"rule_id": _text(rule.get("id"), 40), "rule_level": rule.get("level"),
                             "rule_description": _text(rule.get("description")), "groups": groups,
                             "agent_id": _text(agent.get("id"), 40), "agent_name": _text(agent.get("name"), 200),
                             "srcip": _text(data.get("srcip"), 64), "decoder": _text((rec.get("decoder") or {}).get("name"), 100)
                             if isinstance(rec.get("decoder"), dict) else None,
                             "location": _text(rec.get("location"), 200)}),
    }


Parser = Callable[[dict[str, Any], str, dict[str, str]], dict[str, Any] | str]
PARSERS: dict[str, dict[str, Any]] = {
    "suricata-eve": {"parse": suricata_eve, "tool": "Suricata", "file": "eve.json (one JSON object per line), alert records only",
                     "asset_keys": "dest_ip, then src_ip, then host (host is not in the format reference read; used only if present)",
                     "not_kept": "payload, packet, http, tls, flow and every other record type"},
    "zeek-notice": {"parse": zeek_notice, "tool": "Zeek", "file": "notice.log written as JSON (one object per line)",
                    "asset_keys": "dst, then id.resp_h, then src, then id.orig_h",
                    "not_kept": "file identifiers, actions, suppression and any other log"},
    "wazuh-alerts": {"parse": wazuh_alert, "tool": "Wazuh", "file": "alerts.json (one JSON object per line)",
                     "asset_keys": "agent.name, then agent.ip, then agent.id",
                     "not_kept": "full_log, user names, data fields other than srcip, and manager details"},
}


def parse(fmt: str, text: str, asset_map: dict[str, str], classification: str = "imported",
          max_lines: int = MAX_LINES) -> Parsed:
    """Parse one file's text. Raises KeyError for an unknown format and FileTooLarge above the line limit."""
    parser: Parser = PARSERS[fmt]["parse"]
    lines = text.splitlines()
    if len(lines) > max_lines:
        raise FileTooLarge(len(lines))
    out = Parsed(lines=len(lines))
    seen: set[str] = set()
    for n, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line:
            continue
        if len(line) > MAX_LINE_CHARS:
            out.reject(n, f"line longer than {MAX_LINE_CHARS} characters")
            continue
        try:
            rec = json.loads(line)
        except (ValueError, RecursionError):
            out.reject(n, "not JSON")
            continue
        if not isinstance(rec, dict):
            out.reject(n, "not a JSON object")
            continue
        if storable.problem(rec):
            out.reject(n, "holds a character or a number that cannot be stored")
            continue
        try:
            ev = parser(rec, line, asset_map)
        except Reject as e:
            out.reject(n, str(e))
            continue
        except (TypeError, AttributeError, ValueError, OverflowError):
            out.reject(n, "a field has a type the format does not allow")
            continue
        if isinstance(ev, str):
            out.skip(ev)
            continue
        # The allow-list names fields; it must also hold for what is in them. A kept field is a text, a number, or
        # a short list of those: an object or a nested list there would be a way to store what was not allow-listed.
        if not all(_plain(v) or (isinstance(v, list) and all(_plain(i) for i in v)) for v in ev["attributes"].values()):
            out.reject(n, "a field has a type the format does not allow")
            continue
        if ev["event_id"] in seen:
            out.skip("repeated in this file")
            continue
        seen.add(ev["event_id"])
        out.events.append({"schema_version": "1.0", "classification": classification,
                           "evidence_ref": f"{fmt}:line:{n}", **ev,
                           "attributes": {**ev["attributes"], "parser": PARSER_VERSION}})
    return out


def describe() -> list[dict[str, Any]]:
    return [{"format": k, **{f: v for f, v in p.items() if f != "parse"}} for k, p in PARSERS.items()]
