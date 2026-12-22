# Offline telemetry parsers

Status: **fixture-only**. Three parsers turn a file an operator exported into normalized events
(schema 1.0). They were written from each tool's published format and are tested on synthetic files
in `fixtures/synthetic/telemetry/`. No file from a real deployment has been read, so expect field
differences across tool versions and configurations.

Nothing here connects to a sensor, a manager or a network address. There is no fetch and no agent.

| Format id | Tool and file | Asset looked up by | Event class | Severity |
|---|---|---|---|---|
| `suricata-eve` | Suricata `eve.json`, `alert` records only | `dest_ip`, then `src_ip`, then `host` | `network`; outcome is `alert.action` | `alert.severity` 1 → high, 2 → medium, anything else → low |
| `zeek-notice` | Zeek `notice.log` written as JSON | `dst`, `id.resp_h`, `src`, `id.orig_h` | `network` | always low: a notice carries no severity |
| `wazuh-alerts` | Wazuh `alerts.json` | `agent.name`, then `agent.ip`, then `agent.id` | group `authentication_failed`/`authentication_failures` → authentication failure; `authentication_success` → authentication success; `syscheck` → file; otherwise other | `rule.level` 0–3 info, 4–6 low, 7–11 medium, 12–14 high, 15–16 critical |

The severity bands and classes are this platform's choices, not the tools' own judgement. The tool's
number is kept in the event (`tool_severity`, `rule_level`) so the choice can be revisited.

## What an operator supplies

- The file's text, one JSON object per line.
- An **asset map**: a JSON object from an address, host name or agent name to an asset's external id.
  The tools report addresses and agent names, not this platform's assets, and nothing is guessed.

## What happens to each line

- **Parsed**: becomes an event and goes through the ordinary import (deduplication on source and
  event id, quarantine, detection). Importing the same file again adds nothing.
- **Skipped**: a record that is not a security event for this parser (a Suricata `flow` record), or a
  line repeated in the same file. Counted by reason.
- **Rejected**: not JSON, missing a required field, a timestamp without a time zone, or no mapped
  asset. Reported with line number and reason (first 50 in the response) and **not stored**.
- A mapped asset id the tenant does not have is quarantined by the import as `unknown_asset_reference`.

## What is kept and what is not

Only a fixed list of fields is stored (signature id and name, category, addresses, ports, protocol,
notice type and message, rule id, level, description and groups, agent id and name, source address,
decoder, location). Not stored: Suricata `payload`, `packet` and protocol detail; Wazuh `full_log`,
user names and other `data` fields; Zeek file identifiers. Addresses and agent names are stored and can
be personal data: set a retention period.

## Use

- API: `POST /api/v1/imports/telemetry` with `format`, `content`, `asset_map`, optional
  `classification` (`imported` by default). Needs `events.import`. At most 5,000 lines and 4,000,000
  characters per request. `GET /api/v1/imports/telemetry/formats` lists the formats.
- Larger files: `python scripts/telemetry_import.py --tenant <slug> --format <id> --asset-map map.json <file>`;
  add `--dry-run` to parse without storing.

## Known limits

- Event ids: Suricata uses `flow_id`, signature id and timestamp; Wazuh uses the alert `id`; Zeek has
  no record id, so a hash of the line is used. Two byte-identical Zeek notices are one event.
- Suricata's top-level `host` field and the reading of priority 1 as most severe come from common
  practice and the shipped classification file, not from the format reference that was read.
- No Wazuh schema page was found; field names come from the documentation's example alerts. The
  legacy non-ISO Wazuh timestamp is rejected.
- Zeek TSV logs, Suricata records other than alerts, Sysmon, Windows event logs and cloud logs are
  not parsed.
- Three rules read these events. The authentication-burst rule counts Wazuh authentication failures.
  The relay rule `sensor-high-severity` raises one alert per asset, sensor rule and clock hour when a
  Suricata or Wazuh record is banded high or critical; it passes on the sensor's judgement and does not
  examine what the sensor rule detects. Zeek notices carry no severity, so that rule raises nothing for them.
  The rule `unlisted-destination` raises one low-severity alert per asset, destination address and day (UTC)
  when a Suricata or Zeek record has a source inside the ranges the tenant stored as internal and a routable
  destination outside them that is not on the tenant's stored list. Until a tenant administrator sets an
  internal range the rule raises nothing. These records are a sensor's alerts and notices, not connection
  logs: the alert does not show that a connection succeeded or that data was transferred, and a destination
  no sensor wrote a record about is never seen. Everything else is stored and searchable only.
