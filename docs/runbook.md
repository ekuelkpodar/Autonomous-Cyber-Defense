# Runbook (local development and demo)

This runbook covers the MVP only. There is no production deployment procedure because the platform is
not ready for production (see IMPLEMENTATION_STATUS.md).

## Services and ports

| Service | Address | Notes |
|---|---|---|
| API + web console | `127.0.0.1:8000` | `/api/v1`, OpenAPI at `/api/v1/docs` |
| Vite dev server (optional) | `127.0.0.1:5173` | `cd apps/web && npm run dev`; proxies `/api` to 8000 |
| PostgreSQL | `localhost:5432` (local) or private Compose network (not published) | databases `acip`, `acip_test` |

## Environment variables

See `.env.example`. Secrets are never committed. `ACIP_DATABASE_URL` is the non-owner application role;
`ACIP_DATABASE_ADMIN_URL` is the owner role, used only by migrations, tenant provisioning and demo reset.

## Health

- `GET /api/v1/health/live`: process is up.
- `GET /api/v1/health/ready`: database reachable and schema migrated (503 otherwise).
- `GET /api/v1/overview` (authenticated): `outbox_backlog`, `outbox_dead`, quarantine count and dataset
  freshness for the tenant.
- `GET /api/v1/graph/reconcile`: projection versus source consistency.
- `GET /api/v1/audit/verify` (auditor/admin): audit hash chain check. One request checks at most 50,000 entries; while `ok` is `null`, repeat with
  `?after_seq=<next_after_seq>` until `complete` is `true` or `ok` is `false`. A continued reply never says `ok: true`: it
  checked only what follows the given sequence (`ok_after_seq`). The log passes when every window from the first was followed
  and none was `false`; the console does exactly that, and `scripts/audit_anchor.py verify` checks the whole log in one run.
- `GET /api/v1/audit/anchors` (auditor/admin): the tenant's anchors compared with its audit log; see Audit anchors.
  The request rehashes at most 50,000 chain entries; with a longer log and no problem found `ok` is `null`. The
  script's `verify` command checks the whole log.

## Migrations

```bash
make migrate                                  # upgrade to head
.venv/bin/python -m alembic downgrade -1      # roll back one revision (destroys that revision's data)
.venv/bin/python -m alembic current
```

The initial migration creates the `acip_app` role using `ACIP_APP_DB_PASSWORD`, so the owner role needs
`CREATEROLE` (or be a superuser). Take a `pg_dump` before any migration on data you care about.

## Demo walkthrough

1. `make seed-demo`, `make api`, open http://127.0.0.1:8000.
2. Sign in as `analyst@demo-a.example`. Overview shows 3 assets, 8 events, 1 open finding, 3 alerts.
3. Alert triage: open each alert to see the reasons and linked events.
4. Graph explorer: start from "Demo web server 01" to see asset → finding → advisory → service.
5. Select the alerts, open an incident, run the evidence-backed summary, add a note, export the bundle.
6. Draft a response plan with `isolate_endpoint`: policy denies it. Draft `recommend_isolation_review`,
   validate, simulate.
7. Sign in as `approver@demo-a.example`, open the plan, approve: state becomes VERIFIED SIMULATION.
7a. Controls and obligations: the seeded synthetic catalog shows one control passing, one expired and one
   awaiting review. As `approver@demo-a.example`, open SB-03 and accept the evidence, then open an
   obligation and record its applicability. Nothing passes until both are done.
8. Sign in as `auditor@demo-a.example`: Audit shows every step and the chain verification.
9. Sign in as `analyst@demo-b.example`: none of tenant A's data is visible. Drafting any isolation plan
   against the PLC there is denied (`safety_observation_only`).
10. Verify the export: `.venv/bin/python scripts/verify_export.py <bundle.zip> --key <ACIP_EXPORT_SIGNING_KEY>`.
    Exit 0 means every file and the manifest's HMAC match. The key may be given in `ACIP_EXPORT_SIGNING_KEY` instead of
    `--key`, which keeps it out of the process list. Without a key (or with an empty one) the script exits 2: the files were only compared
    with the manifest inside the same archive, which someone who rewrote both would also pass. The HMAC uses a shared key,
    so it shows the bundle was made by a holder of that key, not by whom.
11. `make reset-demo` wipes and re-seeds only tenants flagged `is_demo`.

## Troubleshooting

| Symptom | Likely cause | Action |
|---|---|---|
| `health/ready` 503, `schema: not migrated` | Migrations not applied | `make migrate` |
| Login returns "Unknown identity" | Demo tenants not seeded, or wrong database | `make seed-demo`; check `ACIP_DATABASE_URL` |
| Imports succeed but no alerts / empty graph | Worker not running | Set `ACIP_INLINE_WORKER=true` or run `make worker`; check `outbox_backlog` |
| Graph pages show "graph store is unavailable" (503), `health/ready` reports `graph: unreachable` | Neo4j is down or `ACIP_NEO4J_*` is wrong | Start Neo4j (`make neo4j` locally); projection jobs retry on their own. If `/graph/reconcile` is still inconsistent afterwards, `make graph-rebuild` |
| Two burst alerts became one closed "merged into" alert and one open alert | Late events joined two episodes | Expected; the older alert continues with all events |
| `outbox_dead` > 0 | A handler failed 5 times | Inspect `outbox.last_error`; fix the cause; set the row back to `pending` |
| Events land in quarantine | Unknown asset, wrong payload tenant, or schema error | See the reason on the Imports page; import inventory first |
| Feed shows `stale` | Snapshot older than the freshness SLO | Expected for the bundled snapshots (KEV after 72 h, EPSS after 48 h, NVD after 7 days); a stale feed is not "no findings" |
| Docker build fails with `CERTIFICATE_VERIFY_FAILED` | A TLS-inspecting proxy sits between the build and the package registries | See "Building behind a TLS-inspecting proxy" below |
| API refuses to start in production | Development defaults detected | Set real secrets, disable dev auth (and note: no production login exists yet) |
| psql as owner shows zero rows | Forced RLS applies to the owner too | `SELECT set_config('app.tenant_id', '<tenant uuid>', false);` first |

### The console is blank or the graph view does not draw

Every answer carries a Content-Security-Policy (`apps/api/main.py`). The console may load only its own files, so:

- A console served from another origin than the API cannot call it under `connect-src 'self'`; serve both from one origin.
- After an upgrade of the graph library its one injected style rule may differ from the hash in `GRAPH_STYLE`. The
  browser console names the new hash; `make test-e2e` fails on the violation. Replace the hash after reading the rule.
- A proxy that injects a script or a style into the page will be blocked. That is the policy working.

## Recovery

- **Rebuild the graph projection**: `make graph-rebuild` clears and rebuilds every tenant's Neo4j
  projection from PostgreSQL and exits non-zero unless each is consistent (`--tenant <slug>` for one).
  Neo4j is derived data and is **not backed up**: after losing it, start an empty Neo4j and rebuild.
  Covered by `test_t18_graph_can_be_rebuilt_from_source_tables`.
- **References between tenants**: `make check-tenant-references` (with `ACIP_BACKUP_DATABASE_URL`, the same role as the
  restore drill) reads every single-column foreign key between two tenant tables and reports rows whose two tenants
  differ. It only reads and repairs nothing; exit code 1 means it found a row. Run it once after upgrading past
  2026-12-30: until then `POST /plans`, and `POST /agent-runs` for an alert triage that also named an incident, stored
  an incident id of another tenant when one was sent (the id is not guessable, so a finding is unlikely). A reported row
  (in `action_plans`, `agent_runs` or `incident_timeline`) was visible only to the tenant that holds it, and showed that
  tenant nothing of the other's incident. What to do with it is a person's decision: the link can be cleared by the
  database owner.
  Not looked at: ids inside JSON columns.
- **Database backup / restore**: `pg_dump -Fc` / `pg_restore` of the `acip` database plus a copy of
  `ACIP_ARTIFACTS_DIR`. Tenant tables use FORCE ROW LEVEL SECURITY, so **the plain owner role cannot take
  a backup** (pg_dump refuses rather than silently dumping no tenant rows). Use a superuser or a dedicated
  role: `CREATE ROLE acip_backup LOGIN BYPASSRLS CREATEDB PASSWORD '...'; GRANT pg_read_all_data TO
  acip_backup;`. Treat that credential like the database itself: it reads every tenant.
  `make restore-drill` (with `ACIP_BACKUP_DATABASE_URL`) dumps, restores into a scratch database, and
  checks row counts, every tenant's audit chain, tenant isolation for the application role and that the
  restored tables imply the graph Neo4j currently holds (read-only; `--no-graph` skips it), then drops the scratch database. The report also counts projection messages the worker had not finished when the backup was taken (`projection_messages_not_done`): when that is not zero a graph mismatch is expected and the check still fails; let the worker finish and run the drill again. Covered by `test_t18_backup_restore_drill`. Not covered:
  restoring the artifacts directory, point-in-time recovery, restoring onto a different server version
  (a newer client against an older server is handled).
- **Rollback of a release**: redeploy the previous image; migrations are reversible one revision at a
  time but downgrade drops data introduced by that revision.

## Building behind a TLS-inspecting proxy

The Dockerfile accepts the proxy's CA as an optional build secret named `extra_ca`. It is mounted for
the dependency-install steps only and is not written into the image. With Compose, add an override file:

```yaml
# compose.proxy.yml (keep it out of the repository)
services:
  api:
    build:
      network: host                      # only if the proxy listens on the build host's loopback
      args: {HTTPS_PROXY: "http://127.0.0.1:3128", HTTP_PROXY: "http://127.0.0.1:3128"}
      secrets: [extra_ca]
secrets:
  extra_ca: {file: /path/to/proxy-ca.crt}
```

```bash
make demo COMPOSE="docker compose -f infra/docker-compose.yml -f compose.proxy.yml"
```

Without a proxy nothing changes: the secret is optional and `make demo` works as is.

`make demo-test` takes the same override: `COMPOSE="docker compose -f infra/docker-compose.yml -f compose.proxy.yml" ./scripts/compose_e2e.sh`.
The script starts its stack with `ACIP_AI_GATEWAY_MODE=LOCAL_ENFORCE`, because the browser test exercises the
in-process demo tool; the stack is removed afterwards. `make demo` itself stays in `OBSERVE` unless you set the variable.

## Reference feeds

| Feed | Bundled data | Live mode (`ACIP_ALLOW_LIVE_FEEDS=true`) |
|---|---|---|
| `cisa-kev` | Full catalog snapshot | Whole catalog from `www.cisa.gov` |
| `nvd-cve` | Subset: 14 CVE records | CVEs modified in the last 7 days from `services.nvd.nist.gov`, paged with a 6.5 s pause (no API key). A window that does not fit in 20 pages fails instead of loading partially. **Not exercised against the live API by any automated test** |
| `first-epss` | Subset: scores for the same 14 CVEs | None. Scores are as old as the snapshot |
| `synthetic-advisories` | Project fixture | None |
| `osv` | **Synthetic** fixture: 3 OSV-schema records about packages that do not exist | None. Real OSV files are loaded from disk (below) |
| `mitre-attack` | Subset: 11 techniques (v20.1) | None |
| `mitre-d3fend` | Derived subset: mappings for those 11 techniques (1.6.0) | None |

Each source owns its own columns of a vulnerability record (KEV: listing and dates; NVD: description,
CVSS, applicability; EPSS: score and date), so loading one never overwrites another. An NVD record
older than the stored one is ignored, as is an older EPSS score. After a sync, findings are re-matched:
a finding the reference data no longer supports is closed automatically and reopens if it applies again;
`false_positive` and manually resolved findings are left alone.

### Loading NVD files from disk

To get beyond the 14 bundled records, download NVD's yearly files yourself (`nvdcve-2.0-YYYY.json.gz`
from the NVD data feeds page; check each against the SHA-256 in its `.meta` file) and load them:

```
make nvd-import FILES="/data/nvd" ARGS=--rematch
```

Nothing is downloaded by the tool. Each file is one transaction, recorded with its SHA-256, and skipped
when already loaded (`--force` re-applies it). Records NVD marks Rejected are counted and left out; where an earlier NVD copy of that CVE is held and is not newer, its affected products are emptied (`retracted` in the report), so its findings close at the next match. A
file that is truncated or not NVD CVE 2.x loads nothing and the command exits non-zero. `--rematch`
queues finding re-matching for every tenant; the worker must be running for it to happen. One real year
(2021: 22,620 records) took 8 s and 93 MB; the full history has not been loaded, so expect to size the
database for it. Bundled EPSS scores cover only the 14 bundled CVEs.

### SBOM import

Imports, "SBOM for asset": a CycloneDX JSON (1.4 to 1.6) or SPDX JSON (2.2, 2.3) file becomes the
component list of one asset and replaces the list an earlier SBOM recorded for it. API:
`POST /api/v1/imports/sbom?asset=<external id>[&sha256=<digest>]`.

- If you have the file's SHA-256 from where you obtained it (a release page, a build log), enter it.
  A file that does not match is refused and nothing is imported. A match means the file is the one the
  digest was made for; it does not tell you who made it. Signatures are not checked.
- Hashes a document states for a component are stored and compared with what the tenant already holds
  for the same package: the earlier record for this asset, and other assets listing the same package
  URL. Differences are counted in the import's details (`integrity.hash_differences`, with up to 20
  examples). A difference is a reason to look: two tools can hash different files of one package. The
  platform never has the package file, so it cannot say which hash is right.
- A component with a malformed hash, an invalid package URL or a version that contradicts its package
  URL goes to quarantine; the rest of the document is imported.
- From SPDX only packages are read. The package the document describes is the subject, not a component.
  When a package carries several CPEs (some tools list guesses) none is used; it is matched by package URL.

### Importing sensor files

Suricata EVE alerts, Zeek notices (JSON) and Wazuh alerts can be imported from a file you exported.
Nothing is fetched. You need a JSON asset map from addresses or agent names to asset external ids.

```
python scripts/telemetry_import.py --tenant demo-a --format wazuh-alerts --asset-map map.json alerts.json --dry-run
```

Drop `--dry-run` to store. Rejected lines are printed with line number and reason and are not stored.
Formats, kept fields and limits: [integrations/telemetry-parsers.md](integrations/telemetry-parsers.md).

### Loading OSV files from disk

OSV-schema advisories name packages by ecosystem and package URL, which is what an SBOM component
usually has instead of a CPE. Only a synthetic fixture is bundled. To match real packages, download the
files yourself (OSV publishes one `all.zip` per ecosystem) and load them:

```
make osv-import FILES="/data/osv/PyPI-all.zip /data/osv/npm-all.zip" ARGS=--rematch
```

Nothing is downloaded by the tool and an archive is read in place, never extracted. A path can be a
record, a list of records, a `.zip` or a directory; each path is one transaction, recorded with its
SHA-256, and skipped when already loaded (`--force` re-applies it). A path with any unreadable part
loads nothing and the command exits non-zero; malformed records are counted in the report and left out.
A withdrawn record is kept with no affected packages, so findings that rested on it close. A record
whose id another source already holds (an OSV record published under a CVE id that NVD loaded) is left
to that source. A component is confirmed only when its package URL (without version) equals the
advisory's and its version is on the advisory's list or decidably inside a range; versions are ordered by
SemVer (npm, Cargo, Go, Hex, Pub), PEP 440 (PyPI) or the dpkg rules (Debian); for other ecosystems a
version that is not a dotted number (a Maven qualifier, an RPM release) gives a candidate for a person to
check, as does any version or range bound the rules cannot read. When an
OSV record names a CVE that is loaded, the finding is recorded once, against the CVE, and says which
advisory produced the match; otherwise it stands on the OSV record. No real ecosystem archive has been
loaded yet, so load time and database size are unmeasured.

### Trying a different alert threshold

### The destination rule and its settings

The rule `unlisted-destination` raises nothing for a tenant until a tenant administrator stores at least one
internal range: Alert triage, "Destination rule: this tenant's settings", or
`PUT /api/v1/detection-rules/unlisted-destination/settings` with `internal_ranges`, `allowed_destinations` (networks in
CIDR form, at most 50 each) and the `expected_version` last read. The platform never proposes a range. To see what a
set of ranges would give before storing it, use "Destination rule: replay with other ranges" on the same page; the
replay reads stored records and writes nothing. A record is judged once, when detection runs for its import (normally
seconds later), with the settings stored at that moment: records already judged are not judged again and alerts already
raised stay. A range that covers every address, an IPv4 range written inside IPv6 and a range with an interface zone are
refused, because each would be shown as configured while deciding nothing. A stored entry that cannot be used (stored
before these checks, by a restore or by hand) is left out and named in the settings view with its reason; the rule
judges with the other entries, and imports and the other rules go on. Store the settings again to remove it. A
destination reached through NAT64 (`64:ff9b::/96`) is judged as its IPv4 address (rule version 2; the local-use prefix
`64:ff9b:1::/48` is not translated). Rule version 2 has its own alerts: on the day of the upgrade an asset and
destination that already had a version 1 alert can get a second one, once. Suppressing one alert of this rule suppresses the rule for that asset, every destination, until it expires. An empty internal list switches the rule off for the
tenant. An alert of this rule means a sensor wrote a record naming that address; it is not a connection log and does
not show a transfer.

On the Alerts page, "Replay stored events against a candidate threshold" shows what the
authentication-failure rule would have raised with another threshold or window, next to the rule as
shipped, from the same stored events. Nothing changes: no alert is written and the rule keeps its
settings. Use the result (it lists which judged alerts would be dropped and how many unjudged ones
would be added) as the evidence for a rule change, which is a code change to
`packages/detection/rules.py` with a new rule version. A replay reads at most 200,000 events; narrow
the interval if it refuses. Each replay is audited.

To put a candidate on record, give your reasons under the replay result and choose "Record as a
proposal" (`POST /api/v1/detection-rules/auth-failure-burst/proposals`). The server replays the
candidate again and stores that result with your reasons. Someone else with the approver or tenant
administrator role then approves or rejects it under "Rule-change proposals" on the same page; the
author cannot decide their own proposal, and can withdraw it while it is pending. **Approval changes
nothing in detection.** It records that a second person agreed. The rule changes when a developer
edits `packages/detection/rules.py`, bumps the rule version and cites the proposal id; after that the
list shows the proposal as "the shipped rule has these settings". A pending proposal whose rule has
since changed is marked and can only be rejected or withdrawn. Proposals are per tenant, while the
shipped rule is the same for every tenant: an approval is one tenant's view, not a deployment decision.

### Product aliases

Inventory names rarely equal CPE names (`Apache Software Foundation` / `httpd` versus `apache` /
`http_server`). On the Imports page an analyst can state the equivalence; findings are re-matched at
once, those that rely on the alias are marked `alias` with confidence capped at 0.85, and removing the
alias closes them. Aliases are per tenant and audited.

Below the form, "Suggested aliases" lists inventory names that resemble a product in the loaded
advisories, each with the rule that produced it; "Fill in form" copies one into the form for you to
check and add. Nothing is applied by itself. Names that are simply different words (`httpd` /
`http_server`) are not found, and where several vendors publish a product of the same name all are
listed for you to choose.

### Linking controls to D3FEND countermeasures

On a control's page, "D3FEND countermeasures this control is meant to implement" lets an analyst pick a
countermeasure from the loaded subset and submit the link (`POST /api/v1/controls/{id}/countermeasures`
with the D3FEND id, for example `D3-MFA`). A different person with the approver or tenant administrator
role accepts or rejects it. Once accepted, the countermeasure shows the control and its current status
wherever the countermeasure appears: on an alert's "Resembles (ATT&CK)" section and under
`GET /api/v1/techniques/{id}`. Read it as "this is the control we say covers this; here is what its
evidence shows". It is not a statement that the countermeasure is deployed or sufficient, and a
countermeasure with no linked control only means nobody linked one. A wrong link can be withdrawn by an
analyst and proposed again.

## Data retention

Nothing is deleted by default. A tenant administrator sets periods under Settings, Data retention
(or `PUT /api/v1/admin/retention`): days to keep events (counted from import, minimum 30), evidence
and compliance exports (minimum 30) and quarantine records a person marked resolved (minimum 7). An
empty period means keep. "Preview what is due" shows what a run would remove now.

Deletion happens only in the retention job, never in a request. There are two ways to run it:

```
make retention                 # dry run: what is due, per tenant
make retention ARGS=--apply    # delete it
```

- Schedule the second form yourself (cron or a CronJob), or
- set `ACIP_RETENTION_SCHEDULE=daily` for the worker (or for the API when it runs the inline worker).
  The worker then queues one run per tenant every 24 hours, for tenants that have a period set and
  are not under legal hold. The default is `off`. Settings, Data retention shows which of the two
  applies and when the last run happened. The daily run starts 24 hours after the previous one was
  queued, not at a fixed time of day; if more than 100,000 rows of a kind are due, the rest waits for
  the next day.

**Legal hold.** A tenant administrator can place the tenant under legal hold (Settings, Data
retention, or `PUT /api/v1/admin/retention/legal-hold` with `active` and a `reason`). While it is in
place the job deletes nothing for that tenant, however it is started; the periods are kept and apply
again when the hold is released. Placing and releasing both need a reason and are recorded in the
audit log. A demo reset of a tenant under hold is refused. The hold does not cover backups, files an
operator removes by hand, or rows deleted directly in the database, and one administrator can both
place and release it.

One run
removes at most 100,000 rows per kind and per tenant and says when more remain. Each run that deletes
something adds an audit entry with the counts. Never deleted by this job: events an alert was built
on, unresolved quarantine records, the audit log, alerts, incidents, evidence, findings, inventory.
It does not remove anything from backups. Which periods are right is a legal and operational decision for each tenant.

## Audit anchors

The audit log is a hash chain, which shows a change to a single entry. It does not show a log that
someone with database access has rewritten from some point on, or cut short, because every hash can
be recomputed. An anchor is a line saying "at this time, entry number N had this hash", kept in a
file outside the database. Anchoring is **off by default**.

To switch it on, set for the worker (and for the API if the Audit page should show the result):

```
ACIP_AUDIT_ANCHOR_DIR=/mnt/audit-anchors      # storage the database host cannot rewrite
ACIP_AUDIT_ANCHOR_KEY=<32+ random characters, not the export key>
ACIP_AUDIT_ANCHOR_INTERVAL_MINUTES=60
```

The worker then appends one line per tenant to `<tenant id>.anchors.jsonl` each interval, and only
when the tenant's log has grown. A line holds the tenant id, the sequence number, the entry count,
the entry hash, the time, a hash of the previous line and an HMAC; it holds no log content. Without
a worker, schedule `python scripts/audit_anchor.py write` instead. Production refuses to start with
anchoring on and a placeholder key or the export key.

To check: `python scripts/audit_anchor.py verify` (every tenant) or the banner on the Audit page.
Exit 0: every anchor matches. Exit 1: a problem. Exit 2: a tenant has no anchor, so nothing was
checked for it. Run it on a schedule; nothing in the platform runs it for you or alerts on it.

| Problem | Meaning |
|---|---|
| `entry_changed` | The entry an anchor names has a different hash now: the log was rewritten |
| `entry_missing` | The entry an anchor names is gone: the log was cut short or the entry deleted |
| `entries_before_differ` | The number of entries before the anchored one changed |
| `chain_broken` | The hash chain itself does not verify |
| `signature_invalid` | The line was not written with this key, or was altered |
| `anchor_file_edited` | A line before this one was removed or changed |
| `other_tenant`, `out_of_order`, `unreadable` | The file is not this tenant's untouched anchor file |

What an anchor does not give you. The HMAC uses a shared key: whoever has the key and can write the
file can produce a new file that verifies, so keep the key away from the database host if you can.
A directory on the same disk as the database only helps against someone who has database access
and nothing else; mount write-once or remote storage for more (none has been tried here). Entries
written after the latest anchor are not covered. Lines cut from the end of the file cannot be seen
from the file alone, so copy it somewhere else as well. Retention never deletes audit entries, so it
does not invalidate anchors. Restoring an older database backup will show `entry_missing` for
anchors written after the backup; that is correct, and the anchor file tells you how much was lost.

## Container images

Every image (the two build stages in `infra/Dockerfile`, PostgreSQL, Neo4j, the optional collector,
and the CI service containers) is referenced as `name:tag@sha256:...`, so a tag that is repointed
upstream changes nothing here. The price is that a base image changes only when its digest is
bumped. For the application image the build therefore applies Debian's security updates itself
(`apt-get upgrade` in `infra/Dockerfile`, over HTTPS, using the optional proxy CA when one is given),
so two builds on different days can contain different OS package versions; the SBOM written in CI
lists what a build really contains. PostgreSQL, Neo4j and the collector run as published and only
change with their digest. To update a digest:

```
docker pull python:3.13-slim
docker inspect --format '{{index .RepoDigests 0}}' python:3.13-slim
```

Replace the old digest everywhere it appears (`grep -rn <old digest> .`); a test fails if any image is
unpinned or pinned to two different digests. Then run `make test` and let CI rebuild and scan.

To see which pins are behind their tag, run `python scripts/check_image_digests.py` (needs `docker
buildx` and registry access; it reads manifests and pulls nothing). It prints `current`, `stale` or
`unresolved` per image and exits 1 when a pin is stale, 2 when a tag could not be resolved; an
unresolved tag is never reported as current. The workflow `image-digests` runs the same check every
Monday and fails on a stale pin. It has read-only permissions and changes nothing: the bump is still
a person's commit. GitHub runs scheduled workflows from the default branch only, so it does nothing
until this work is on that branch; until then start it by hand (Actions, image-digests, Run workflow)
or read the same table in the summary of the `supply-chain` job, where it is informational. "Current"
means only that the tag has not moved. A tag such as `otel/opentelemetry-collector:0.115.1` names one
release and will normally never move, so for that image the check cannot tell you that a newer
release exists; that needs a person to choose a new tag.

CI (`supply-chain` job) builds the image, writes `sbom.cdx.json` including the OS packages installed
in it, and scans it with grype. A high or critical finding that has a fix fails the job; the usual
remedy is a newer base digest or a dependency bump. Findings without a fix do not fail the job; read
them in the `image-scan.json` artifact. The same job scans the PostgreSQL, Neo4j and collector images
by their pinned digest and puts a severity table in the job summary (`scan-*.json` and
`service-image-scans.json` in the artifact). Those scans are reports and never fail the job: a
finding there is fixed upstream, so the only remedy here is a newer pin, and whether to move is a
person's decision. An image whose scan did not run is listed as "not scanned", not as clean. Locally, `make sbom` writes the SBOM without OS packages, and
`make -s image-packages IMAGE=<image> > os-packages.tsv` followed by
`python scripts/build_sbom.py --os-packages os-packages.tsv` adds them. Nothing is signed.

## Telemetry (OpenTelemetry)

Off by default: with `ACIP_OTEL_ENDPOINT` empty nothing is collected and nothing leaves the process.
Set it to the base URL of an OTLP/HTTP receiver (for example `http://localhost:4318`) and the API and
the standalone worker send spans to `<endpoint>/v1/traces` and metrics to `<endpoint>/v1/metrics`
every `ACIP_OTEL_METRIC_INTERVAL_SECONDS` (default 30). The endpoint receives operational data about
this deployment; point it only at a collector you operate.

To see it locally, the overlay starts a collector that prints what it receives to its own log:

```bash
docker compose -f infra/docker-compose.yml -f infra/docker-compose.observability.yml up -d --build
docker compose -f infra/docker-compose.yml -f infra/docker-compose.observability.yml logs -f otel
```

| Metric | Labels | Use |
|---|---|---|
| `acip.http.server.requests`, `acip.http.server.duration` (ms) | method, route template, status class | Request count, latency, error share |
| `acip.policy.decisions` | kind (permission, plan), outcome, rule | Policy denials |
| `acip.import.records` | import kind, outcome (accepted, duplicate, quarantined) | Ingestion volume, quarantine count, duplicate rate |
| `acip.feed.syncs` | source, status | Reference feed activity |
| `acip.outbox.messages` | topic, outcome (done, retry, dead) | Worker throughput and failures |
| `acip.outbox.lag` (s) | topic | Queue-to-finish delay: for `graph.project` the projection delay, for `detect.events` the detection delay |
| `acip.outbox.handler.duration` (ms) | topic | Handling time per message |
| `acip.outbox.backlog`, `acip.outbox.oldest.age` (s) | topic, status | Worker backlog; alert on a growing backlog or any `dead` message |
| `acip.feed.dataset.age` (s) | source | Source freshness: time since the newest loaded dataset was retrieved |
| `acip.plan.transitions` | new state, decision | Plan states, including plans denied by policy |
| `acip.agent.runs`, `acip.agent.tokens` | provider, status | Agent use. Token numbers are the gateway's own estimate; only the mock provider exists |
| `acip.exports` | outcome (created, failed) | Evidence export failures |

Spans: one per API request (named `METHOD route-template`, continuing an incoming `traceparent`) and
one per outbox message (`outbox <topic>`). The request log line carries the `trace_id`. A message
remembers the trace of whatever queued it, so one trace runs from an import request through detection
to the graph projection it caused.

Limits to know before relying on it:

- When a queued message is merged with an identical one already waiting, the work appears only in the
  trace of the request that queued it first.
- Counters are incremented when the code runs, not when its transaction commits, so a rolled-back
  import is still counted.
- With several API processes each reports the same backlog gauge; aggregate with max, not sum.
- Not measured: alert precision (the labelled-data summary is an API, not a metric), and a failed
  export is counted only when the request itself fails. There are no dashboards, alert rules or SLOs,
  and no database or Neo4j server metrics.
- Tested against in-memory exporters, a local OTLP receiver in the test suite, and once by hand with
  OpenTelemetry Collector 0.115.1 in Compose. Not tested with any metrics or tracing backend.

## Ontology and RDF export

The vocabulary is in `ontologies/` (Turtle modules, SHACL shapes, examples, competency questions). The
modules are drafts written for this repository; they are not aligned with any published ontology, and
the namespace `urn:acip:ont:` is a placeholder until the owner chooses a base IRI.

```bash
make ontology-validate                    # modules parse, examples conform, each invalid case fails its shape, questions answer
make ontology-export TENANT=demo          # Turtle for one tenant on stdout; needs the database
.venv/bin/python scripts/rdf_export.py --tenant demo --format json-ld -o demo.jsonld --validate
```

- `GET /api/v1/ontologies`, `/ontologies/{id}`, `/semantic/mappings`: the vocabulary and how each record
  kind is mapped (any signed-in user with `reference.read`).
- `GET /api/v1/semantic/summary` and `/semantic/validate`: counts and the SHACL result for the caller's
  tenant. "Not validated" (too large) is not "conforms".
- `GET /api/v1/semantic/export?format=turtle|json-ld|nt`: the tenant's records as RDF. Needs
  `export.create` and writes a `semantic.export` audit entry. Answers 413 above 2,000 records of one
  kind; use the script for those (about 16 s to build and 1.2 GB of memory at 10,000 assets).

- `POST /api/v1/semantic/validations` queues a validation of the whole tenant in the worker (same roles as
  the export); `GET /api/v1/semantic/validations` lists jobs and verdicts. One job waits per tenant; if a
  job stays queued, ask again and its message is queued again. The worker holds the whole graph in memory
  (1.2 GB at 10,000 assets) and gives no verdict above 1,000,000 triples. A long job can outlive the
  60-second message lease: a second worker then finds the job locked and skips it.

The export is tenant data leaving the platform: treat the file like a database extract. The API accepts
no RDF and no SPARQL from a caller.

## Dependency network

`GET /api/v1/network/analysis` (console: Dependency network) computes structural measures of the
dependencies a tenant declared between services and assets. It answers 413 above 5,000 nodes or 20,000
relationships and stores nothing. What each number means and does not mean is in
[science/network-science.md](science/network-science.md).

## Simulations

`POST /api/v1/simulations/outage` (console: Risk and simulation) runs the seeded random-outage what-if
and records it; `GET /api/v1/simulations` lists recorded runs. The model, its assumptions and limits are
in [science/simulation.md](science/simulation.md). A run reads and writes this tenant's rows only.

## Ask your records

The *Ask your records* page restates records that contain the words of a question, with sources, or
abstains. It uses the mock provider; set `ACIP_AGENT_PROVIDER=disabled` to turn the answer step off
(the page then shows what was found and no answer). Details: [retrieval.md](retrieval.md).

## Not covered yet

Production deployment, TLS, secret management, monitoring and alerting, capacity planning, scheduling of
the retention job, on-call procedures.
