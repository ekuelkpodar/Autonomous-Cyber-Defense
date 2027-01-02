# Working notes for Claude Code

- Source of truth for scope: `docs/spec/`. Status of everything: `IMPLEMENTATION_STATUS.md`.
- Hard boundary: defensive and read-only towards everything outside the application. No external-write connector, no
  execution state for anything external, no offensive capability. R3/R4 actions exist in the registry only so denial can
  be tested. The one local action is the pause below.
- AI defense expansion (directive of 2026-12-29): read `docs/evolution/ai-defense-progress.md` first, then the plan,
  decisions and backlog next to it. Keep them current; a `docs/ai-defense/` page exists only for something that works.
- Neo4j holds only the rebuildable graph projection. `packages/graph/store.py` is the only module that may
  talk to it; every Cypher template must bind `tenant_id: $t` on every node and relationship pattern (a test
  enforces this); shortest-path templates use `PATH_GUARD` in WHERE instead and belong in `PATH_QUERIES`. Never build Cypher from caller input. Local Neo4j: `make neo4j` (needs `dockerd` running).
- Policy is the Python engine in `packages/policy` by owner decision; do not introduce OPA.
- PostgreSQL is canonical. Tenant access goes through `packages.core.db.tenant_conn` (sets `app.tenant_id`
  for RLS). Never query tenant tables through the owner connection in request paths.
- Every new tenant table: add to `TENANT_TABLES` in a new migration (RLS + grants are applied there) and
  to `TENANT_DATA_TABLES` in `packages/core/provision.py` (a test compares the list with the catalog); extend `tests/test_isolation.py`.
- Never label a capability implemented without a test. Update `catalog/capability_status.yaml`, then
  `make catalog`.
- Checks before committing: `make lint && make test && make test-e2e`.
- Local test DB: `acip_test` on localhost (owner `acip_owner`). Start PostgreSQL with
  `service postgresql start` in cloud containers.
- The restore-drill test needs a role that bypasses RLS; without one it is skipped. Locally:
  `CREATE ROLE acip_backup LOGIN BYPASSRLS CREATEDB PASSWORD 'acip_backup_dev'; GRANT pg_read_all_data TO acip_backup;`
- Compliance: a control or obligation status is never stored; it is derived in `packages/compliance/status.py`
  on every read. Keep it that way, and keep every non-pass path explicit. Do not bundle text of published
  standards; the bundled catalog is synthetic and must stay labelled so.
- Reference feeds: each source owns its own columns of `vulnerabilities` (see `upsert_sql` in
  `packages/connectors/feeds.py`). Bundled NVD and EPSS data are subsets; never describe them as complete.
- OSV: the bundled fixture is synthetic (`FIXTURE-OSV-` ids, fictional packages) and must stay labelled so;
  real OSV data only enters through `import_path` from operator-supplied files, never a fetch. An affected
  entry with `purl` is matched on the package URL alone; keep undecidable versions as candidates.
- SBOM hashes: a component hash is a statement, never call it verified (the artifact is not held); a hash
  difference is reported, not blocked. Only the file digest check (`sha256` on import) may be called verified.
- Finding detection writes alerts in batches (D-11, `_write_finding_batch`): keep one audit entry per alert, written through
  `audit_many` in the order of the chain, and keep each outcome equal to what `upsert_alert` gives (a test compares them).
  Do not batch event detection or any other audit writer without an owner decision.
- AI event intake stores a batch in sets since the owner decision of 2026-12-29 (`service.import_events`, `fold_run`): keep the
  batch judged in its own order (a repeat or conflict inside one batch counts as before), keep `fold_run` equal to one statement
  per event (a test compares a batch with the same events one at a time), runs written in a fixed order, and one audit entry
  per conflict.
- `alert_labels` is append-only (SELECT and INSERT grants only). Rule evaluation must always report
  sample size and interval, and must never change a rule or threshold by itself.
- Retention (`packages/core/retention.py`) deletes nothing without a tenant-set period and nothing from a
  request path: the API only stores periods, the legal hold and previews; deletion is
  `scripts/retention.py --apply` or the worker's `retention.run` message, which is queued only when
  `ACIP_RETENTION_SCHEDULE=daily` (default off). Under a legal hold a run deletes nothing. It
  must never delete the audit log, an event an alert references, or an unresolved quarantine record.
- Container images are pinned by digest everywhere (a test enforces one digest per image). The stale-pin check
  (`scripts/check_image_digests.py`) and the service image scans only report; never make them bump a digest. To update one,
  replace the digest in every file; see docs/runbook.md, Container images.
- Audit anchors (`packages/core/anchors.py`) live in a file outside the database by design: never store one in
  PostgreSQL, never write one from a request path or as an audit entry, and never call the HMAC a signature
  that proves origin. No anchor is `ok: None`, not a pass.
- Alias suggestions are read-only and rule-based (`packages/detection/alias_suggest.py`); never create an
  alias without a person, and keep each suggestion explainable by one named rule.
- Machine credentials (`packages/aigov/machine.py`, D-13): the service holds public keys only: never add a route, column or
  log line for a private key, and never generate one server-side. `machine_collector` holds exactly one permission and no
  person may hold it (a test checks); the intake answers with counts and reads nothing back. Keep one 401 answer and no
  audit entry for every failure before the signature is valid, check headers and time before the body is read or a connection
  taken, keep the revoked-key audit entry throttled (`_note_revoked`) and the small-order key refusal, verify over the exact bytes received, and word a
  signature as "signed with the registered key", never as proof the events are true. `ai_event_batches` is append-only.
  Agent runtimes (owner decision of 2026-12-22): kind `agent_runtime`, role `machine_agent_runtime` with the one permission
  `ai.propose_signed`, bound to one agent. Keep the separate message version (a batch signature must never verify as a decision
  request), the same order of checks and single 401, one decision per signed request, the refusal of a review by the person who registered the key, and the reduced answer (`DECISION_ANSWER`:
  never the stored facts or an alert). `decide()` must not read the credential; never word a signature as proof of which agent asked.
- Destination rule (D-10; a shipped rule since the owner decision of 2026-12-22): `rules.UNLISTED_DESTINATION` uses only the
  tenant's stored settings (`packages/detection/destinations.py`, `destination_rule_settings`): never default, infer or suggest
  a range or a list, and with no internal range raise nothing and say "not configured", never "clean". Rule and replay judge a
  record through `destinations.classify`; keep every record in exactly one group ("could not be decided" is not clean), keep it
  unmapped to a technique, and keep the wording that a sensor record is not a connection log and shows no transfer. A settings
  change applies to records judged afterwards (a record is judged once, when detection runs for its import): never re-judge
  stored records or close alerts from it. A stored entry that cannot be used is left out and named (`stored_networks`), never an error in detection.
- Candidate replay (`packages/detection/candidates.py`): read-only, ranges from the request. Never import the module from the
  detection engine and never store the ranges or list of a replay. Making any other candidate a rule needs an owner decision.
- Rule replay (`packages/detection/replay.py`) is read-only: it must never write an alert, a label or a
  rule parameter, and it compares candidate and shipped rule on the same stored events.
- A rule-change proposal (`packages/detection/proposals.py`) is a record: the server runs the replay it
  stores, the author never decides it, and nothing in detection may read the table. Approval must never
  change a rule; `stale` and `in_effect` are derived on read.
- Matching reads advisories through `vulnerability_products`, which a trigger derives from
  `vulnerabilities.affected`; do not write to it directly. Generated test records must use test-only
  vendor and product names, because shared reference tables outlive a test.
- PostgreSQL checks a foreign key without row-level security: an id of another tenant passes it. Look every id a caller sends up on
  the tenant connection before it is stored in a column (`tests/test_reference_sweep.py` sends another tenant's ids to every write and
  read; `tests/test_body_properties.py` draws them next to the tenant's own valid records, and `make hunt-bodies` draws at random).
  `scripts/check_tenant_references.py` reports such rows and must stay read-only: never make it repair or delete.
  A unique index on a tenant table includes `tenant_id`, or is named with its reason in `UNSCOPED_UNIQUE` (a test enforces this).
  The same file checks from the catalog that every tenant table has row-level security forced with the one policy; `users` and `outbox`
  are enabled, not forced, by design (`NOT_FORCED`). A new append-only table goes into `APPEND_ONLY` there with its migration.
- Every foreign-key column needs an index that starts with it (a test enforces this). After a change that
  touches known assets, queue work with `enqueue_for_assets`, not a whole-tenant message.
- Every graph source query returns an `owner` column: an asset id, the id of the incident, plan, control,
  obligation or evidence whose row it is, or `NULL::uuid`. Call `enqueue_projection(conn, tenant, ids)`
  with ids only when every changed row is owned by them (name the assets at the other end of a new
  relationship too); otherwise without, which projects the whole tenant. Changing an owner needs a new
  `PROJECTION_VERSION`.
- `tenant_counters.events` is kept by triggers on `events`; never write it from application code, and do
  not go back to counting large tables in request paths.
- Declare the request context as `Depends(get_ctx, scope="function")`, never bare: the transaction must
  commit before the response is sent (a test enforces this).
- Telemetry goes through `packages/core/telemetry.py` only. A new span attribute or metric label must be
  added to `ALLOWED_ATTRIBUTES` and must never be a path, query, name, e-mail, token, payload or error
  message; metrics carry no tenant identifier.
- ATT&CK and D3FEND are bundled subsets too. A rule-to-technique mapping (`Rule.techniques`) is the rule
  author's claim; show it as "resembles", never as an observation, and never imply a countermeasure is deployed.
- A control-to-countermeasure link (`control_countermeasures`) is the tenant's statement of intent, accepted by a
  second person. Show the linked control's derived status next to it; never store a status on the link and
  never word it as coverage. A rule that resembles no technique stays unmapped, with the reason in `technique_note`.
- Network science (`packages/network_science`): the snapshot is read from PostgreSQL on the tenant connection
  with constant queries, never from Neo4j. Every measure carries a declaration and is exact; above a limit
  it is refused or reported as not computed, never sampled silently. A measure is not a risk score: do not
  feed one into scoring, alerts or plans without an owner decision.
- Simulation (`packages/simulation`): a run is a seeded what-if over the snapshot, stored with its seed, model
  version, assumptions and snapshot digest. Keep it reproducible (sorted order, one generator), keep the
  requester's probability worded as an assumption, never call a result a prediction, and never let a run
  change a score, an alert, a plan or anything outside the platform.
- Semantic layer (`packages/semantic`, `ontologies/`): the RDF view is built from PostgreSQL on request and
  never stored, with one exception by owner decision D-9: a background job keeps its own graph in
  `semantic_validation_graphs` while it runs. Only `jobs.py` reads that table, the rows go in the transaction that
  stores the verdict or failure, and a running job's partial results are never shown as a verdict; mapping queries are constants run on the tenant connection. Never parse RDF, shapes or
  SPARQL supplied by a caller, and add no SPARQL endpoint. Every relationship carries one assertion kind:
  never emit an inferred or declared statement as `Observed`. "Not validated" is `conforms: None`, not a
  pass; the same holds for a background job (`packages/semantic/jobs.py`) that is queued, failed or too large,
  and a job stores the class name of a failure, never its message. A node batch is checked through `_FocusNodes` and a graph
  that already holds the ontology (`with_ontology`): keep both, or a large tenant's job takes an hour; after a pyshacl upgrade make sure `FAST_FOCUS_LOOKUP` is still true. The modules are drafts with a placeholder namespace and claim no alignment with a published
  ontology; changing a mapping needs a new `MAPPING_VERSION`. `make ontology-validate` after any change.
- Telemetry parsers (`packages/connectors/telemetry.py`) read operator-exported files only: no fetch, no
  sensor connection. Keep the field allow-list (never store payloads, raw log lines or user names), never
  guess an asset (the operator's map decides; unmapped is rejected with a reason), and keep every line
  accounted for as parsed, skipped or rejected. The bundled files are synthetic and must stay labelled so.
- Retrieval (`packages/agents/retrieval.py`): source queries are constants run on the tenant connection and
  bound only to term patterns, the question's own words as exact identifiers, ids an earlier source query returned, and a limit; never store the question or answer, never send records outside the
  gateway, and keep every non-answer an explicit abstention with its reason. A claim without a checked
  citation is withheld. Do not call the lexical check verification of truth.
  A claim also carries assertions (record, field, value, digest of the record as sent); keep every failure withheld,
  keep conflicting records flagged and never resolved, and change the check only with a new `CLAIM_CHECK_VERSION`.
- `sensor-high-severity` relays a sensor's own alert; keep its wording as "relayed" and "as reported", keep it
  unmapped to a technique, and do not widen it to sources other than the parsers' without an owner decision.
- Protection ranking (`packages/simulation/options.py`) orders what-ifs: keep it exhaustive and paired by seed,
  keep "not distinguishable from the next" visible, never word it as a recommendation, and never create a plan from it.
  A cost in a ranking is only ever the requester's stated assumption: never read, default or infer one.
- A plan's `simulation_run_ids` are the author's context: the policy engine must never read them, they stay inside
  the approval digest (only when non-empty, so older digests hold), and nothing may add one except the plan's author.
- Retrieval reads shared advisories only by exact identifier from the question, and dependents only for an asset
  the question names, from the PostgreSQL snapshot. Do not match words against reference data.
- Under RLS a non-leakproof operator (`@@`, `LIKE`) cannot use an index: never add a query that word-matches a
  large tenant table without a bound (see `EVENT_WORD_WINDOW`, `RECORD_WORD_WINDOW`), and never work around it by leaving RLS.
- Graph writes above `ATOMIC_ROWS` are committed in batches, additions before removals (ADR 0002 amendment).
  Keep that order, keep every batch idempotent, and never add an unbounded whole-tenant write or delete. Since D-12 the
  additions go over several sessions (`write_groups`): nodes, then edges once every node exists, then removals in one session.
  A group must not depend on another group of its phase; never put a removal or a cleanup statement in a parallel group.
- A list endpoint with text search passes `scan=` to `paginate` (`SEARCH_WINDOW` rows per request). Keep the
  `search.complete` flag and the continuing cursor: an empty page from a partial search is never "no match".
- The worker handles `graph.project` messages last in a batch, and a whole-tenant projection closes the tenant's
  waiting projection messages in its own transaction. Keep both: closing them anywhere else, or before the
  projection's transaction, could drop a change.
- A list whose joins add at most one row per record passes `page_of=` to `paginate`, so the page is cut from its
  own table before anything is joined. Put filters in `page_where` (constant text); never join the inventory first.
- A continued `GET /audit/verify` reply is never `ok: true` (it trusted the stored hash it started from): keep `ok_after_seq`.
  The audit hash takes its time in UTC. A request id names one AI request: keep the 409 for the same id with other content. A repeat of a held request by the same requester
  waits on its open review (no second one); a repeat of a request that already ran is not denied for the call budget (`already_performed`).
  Contracts refuse what PostgreSQL cannot hold (`packages/core/storable.py`); a new raw-body route must check `storable.problem`
  itself, and a copy kept in quarantine goes through `storable.scrub`.
- Audit entries on request paths are held and appended together just before the commit (`tenant_conn(..., defer_audit=True)`,
  owner decision of 2026-12-29). Keep the guards: a commit with entries still held is refused, a rolled-back savepoint drops
  the entries made inside it, holding ends with the transaction, and anything that reads `audit_log` in a request calls
  `audit.flush(conn)` first. Never hold entries in the worker or in scripts, never write an entry outside its request's
  transaction, and never change the body or the hash for it. An entry carries the time its request's entries were written.
- `GET /audit/verify` checks at most `AUDIT_VERIFY_WINDOW` entries per request. A partial check is `ok: None`
  with `next_after_seq`, never a pass; a continuation must chain to the stored hash of the entry it continues from.
  `GET /audit/anchors` bounds its chain part by the same window and is `ok: None` when the log is longer and
  nothing is wrong; the scripts keep checking the whole log.
- The snapshot digest covers the redundancy flag since `dependency-snapshot-1.1`. Anything a simulation reads from
  the snapshot must be in the digest; a change there needs a new version in `SNAPSHOT_VERSIONS`, and a stored
  run is checked with the version it recorded.
- AI governance (`packages/aigov`): `decide()` stays pure and reads only server-resolved facts; never give it text,
  model output or `content_flags`. Modes are OBSERVE (default), SHADOW, LOCAL_ENFORCE; the only "tool" is a row in
  `ai_fixture_effects`: never add a network call, a real tool or a production enforcement mode. `ai_events` and
  `ai_decisions` are append-only. A changed rule needs a new `AI_POLICY_VERSION`; a review releases one identical
  request once and the request is evaluated again. Keep the wording "would allow" / "allowed locally", keep gaps
  stated, and never word a decision as an observation or as prevention outside the demo tool.
- Delegation rate (`max_calls_per_minute`, policy .5): optional, off unless stated, counted from this service's own allowed decisions
  (other request ids, each once). Keep the row lock in `resolve(..., lock=True)` that only `evaluate` sets, keep a denial free of budget,
  effect and alert, and never word it as a cost or token limit.
- AI rules (`packages/aigov/rules.py`) are evaluated read-only: never write an alert, label or parameter from there,
  and never move a rule from `shadow` to `alerting` without an owner decision. AI-01 is alerting since the owner decision of
  2026-12-29: its alert is written only in `packages/aigov/observed.py`, at event intake, with the same `judge` the
  evaluation uses (a test compares). Keep it judged once per event, undecided cases raising nothing, one alert per agent,
  destination and UTC day, and the wording "reported by a source", never a transfer. Keep each guard: what cannot be
  decided is `insufficient_evidence` or `nothing_examined`, never `no_finding`. A changed rule needs a new revision
  and `RULES_VERSION`.
- Granted against requested (`packages/aigov/grantuse.py`): read-only and bounded by `DECISION_CAP`; keep the words "requested" and
  "allowed here", never "used" or "unused", keep a capped read `complete: None`, and feed it into no rule, score or suggestion.
- `ai_delegation_revisions` is append-only, dated by the server and holds a grant's limits only (never its purpose
  text); write it only through `service._delegation_revision`, and word it as what was recorded, not what was used.
- `ai_destination_revisions` is append-only and dated by the server; never accept an effective date from a caller.
  AI baselines (`packages/aigov/baselines.py`) and related records (`packages/aigov/correlate.py`) are read-only:
  a value above its usual range is not an alert or a score and must feed nothing; fewer than `MIN_HISTORY_DAYS`
  is `insufficient_history`; an inferred join is never shown as exact and nothing is added to an incident.
- AI data security (`packages/aigov/datasec.py`, `supply.py`): metadata only: never add a column or field for a document
  body, memory text, prompt or model file, and never open a model or package. A caller of a retrieval check sees only
  `not_available`; keep the real reason server-side. A memory write stays a proposal until another person approves it,
  history is append-only, and `decide.py` / `service.resolve` must never read memory (a test checks the source). A
  component digest is `declared`, never verified; `approval_matches_digest` and the flags are derived on read.
- AI inventory in the graph and RDF view: agents, tools, destinations and delegations, and since the owner decision of
  2026-12-22 components, document records, cloud resources with a standing link, and the two "requested" edges. Every edge
  is declared (`asserted`, `core:Declared`) except `REQUESTED_TOOL` / `REQUESTED_DESTINATION`, which are derived from stored
  decisions (`asserted` false, `core:Inferred`): keep them worded "requested", never "used", with no count and no outcome,
  and never `Observed`. Tenant-wide owner (`NULL::uuid`). A cloud resource is shown through `projected.RESOURCE_LABEL` (type and
  digest prefix; never any part of the identifier, which can hold the account) and a component's approval through `projected.COMPONENT_STATE`; a first request queues a
  projection only for a pair the inventory holds. Never project a run, event, decision, check or memory as a node, or
  a purpose, prompt, digest, supplier, source reference, account or owner tag, and never let a decision read the graph.
  Snapshots and what-if still read the four declared kinds only; widening them needs an owner decision.
- AI what-if (`packages/aigov/whatif.py`): pure and deterministic over a snapshot of declared records (`agent_tool_unavailable` takes one
  tool from one agent's delegations only and needs `agent_ref`; every other kind refuses one); keep
  recovery, reachability and service impact reported as unknown, refuse what is not modelled, and never word a
  result as a prediction. `ai_snapshots` and `ai_simulations` are append-only; a snapshot is taken only on a
  person's request and never automatically; a changed rule needs a new `MODEL_VERSION`, a changed query a new
  `AI_SNAPSHOT_VERSION`.
- Specialists (`packages/aigov/specialists.py`): read-only functions wired to tested handlers. Never add one without a
  handler and a test (mark it unavailable with the reason instead), never let one write beyond its audit entry, call
  another specialist, retry, or call a model, network or tool, and keep every result worded as a suggestion.
- Collector coverage (`service.coverage`): bounded per source (`SOURCE_WINDOW`, `MAX_SOURCES`); never aggregate all of `ai_events` in a request,
  keep `events_window_reached` and the stated window wherever a count is shown, and keep it one small statement per source.
  The same holds for every AI read: a query on `ai_events` in a request is bound by a time window, a kind, a source or an agent that an index
  starts with (migrations 0043, 0044; `service.source_heartbeats`, `baselines._FIRST`), never a GROUP BY over all of a tenant's events (a test scans the statements).
  Compare events with the inventory by looking up the names they use (`= ANY(:r)`), never against "the first N" rows; a read that stops at
  a cap says so (`complete: None`, `read_limits`) and judges nothing on the part it did not read.
- AI overview (`packages/aigov/overview.py`): counts of stored rows only, each with its total and the view that lists
  it; keep the decision window and cap stated, keep "would" for SHADOW and "locally" for the demo tool, and never add
  a score or a number that no query produced. A console view that has no data says so instead of being left out.
- Cloud listings (`packages/aigov/cloud.py`): operator-supplied files only: never add a cloud API call, SDK or credential. Keep the
  field allow-list (identifier, account, type, region, the one named owner tag), never store the file, never delete a resource a
  later export lacks, never let an older export overwrite a newer one, and word it as an inventory with its stated age, never as
  coverage. `ai_cloud_imports` is append-only. The AI type list is the maintainers' own: keep it labelled so.
  A cloud link (`ai_cloud_links`) is one person's statement: never derive or suggest one from a name, tag or type, never word it as
  observed or as use, withdraw instead of deleting, and let no decision, rule or score read it without an owner decision (the graph shows a
  standing link as a declared edge since the owner decision of 2026-12-22).
- SPDX 3 AI reader (`packages/aigov/spdx_ai.py`): same rules as the ML-BOM reader; the `@context` is compared as text and
  never fetched, `validated` stays `None`, and no `ai_*` text or assessment field is read without an owner decision.
- ML-BOM reader (`packages/aigov/mlbom.py`): pure, allow-listed metadata from an operator-supplied document; never
  keep model-card text, never store the document, never fetch. `ai_document_revisions` and
  `ai_framework_link_reviews` are append-only. A retrieval check is never worded as a read. A link review is one
  person's opinion for one catalog version: never word it as evidence, verification or conformance.
- Framework references (`frameworks.py`): identifiers and titles only, and only ones read from the publisher's page
  (record the date). The ATLAS list in `fixtures/public/atlas` is derived (ids and names, no descriptions): regenerate it from the
  publisher's file and update both hashes together, and never map an event or alert to an ATLAS technique without an owner decision. Every rule link stays `proposed` until a person reviews it; never word anything as conformance.
- Category mappings (`packages/aigov/mappings.py`): the tenant's own statements, append-only, proposed by one person and reviewed by another.
  Never ship, seed, suggest or derive one, never let a rule, decision, score or coverage state read the table (a test lists its readers), and
  word one as two people's opinion, never as evidence, conformance or coverage. A record the list in use lacks is flagged, never re-pointed.
  A category statement (`ai_category_statements`: owner, residual risk, not applicable) is one person's record under the same rules: it
  changes no derived state or count and hides nothing.
- Framework versions (`packages/aigov/fwversions.py`, migration 0038): operator-supplied files only, read with `yaml.safe_load`, never a
  fetch; keep the allow-list (identifier, name, kind, parent, related ids; never description, "use" or case-study text). The three
  tables are shared and append-only: a version's state never changes, going back is a new activation row, and only
  `scripts/framework_import.py` stores a version or puts one in use (no route). A version in use changes what references show and
  nothing else; a link whose identifier it lacks is flagged, never dropped or re-pointed. Tests use their own framework name and remove it.
- Sector profiles (`sectors.py`): an exercise calls existing services only (no new write path, one actor) and is
  `exercised` only when a test runs the exercise with synthetic records; otherwise
  `template`. No real facility data. Integration contracts (`integrations.py`) are proposals, off by default: an
  adapter validates a local document and stores nothing, never fetches, and the proposal export must stay inert (no
  token, endpoint or command field, not even an empty one, and nothing sent). In the export "reviewed" means a person's
  recorded review of the plan's current digest, never that the plan was simulated.
- Containment (`packages/aigov/containment.py`, directive of 2026-12-29, decisions AD-1 to AD-7): a pause is a fact
  `service.resolve` reads (applied and lease not ended), never a write to the agent's record, and its whole effect is this
  service's own decisions. Keep the order (alert that holds a denied request of the agent, stored what-if of that pause, another
  person's authorization, LOCAL_ENFORCE, lease, release, verification by someone who did not apply it), both budgets, no alert
  for a pause denial, and probes that record nothing. A missing probe is `insufficient`, never verified. Never let a rule, score,
  model or job propose, authorize, apply or extend one, never add an action to `ACTIONS` as implemented without a handler and a
  test, and never word a pause as stopping an agent outside this service. `containment.py` may import `service`; not the reverse.
  `containment.readiness` is a read-only list of what a proposal check would find: never let it propose, store or be read by anything that decides.
  Autonomy (`packages/aigov/autonomy.py`): pure table; containment asks it at proposal and at apply. Keep each input able only to lower the
  level (property tests), A5 and A6 unavailable, an unknown input most restrictive, OT and safety-critical assets at A1, and every action in
  `ACTION_LEVEL` exactly when it is implemented. A changed row needs a new `AUTONOMY_VERSION`.
  `block_agent_tool` is the same record with a tool: keep it to this agent's requests that name the tool (any version), keep the
  apply check that a request with another tool is unchanged, never write the tool's record, and keep its what-if exact
  (`agent_tool_unavailable` for this tool and this agent; the tenant-wide `tool_unavailable` does not match). Denying a tool to every agent (`disable_demo_tool`) needs an owner decision.
  `route_to_manual_review` is the same record, softer (AD-12): what would be allowed for the agent waits for a second person through
  the existing review; keep it unable to change a denial, keep the harder containments deciding first, and keep its what-if (the pause's)
  worded as the most that could be lost.
  `suspend_delegation` is the same record with a delegation: keep it narrower than a pause (only requests under that delegation or a
  grant derived from it; the apply check refuses if a request under another delegation would change), never revoke or edit the delegation.
  The response stage of an incident (`packages/aigov/response.py`) is derived on read and never stored; nothing closes an incident
  automatically, and the close route keeps refusing (409) while a containment that names it is unfinished or no disposition code is given.
- AI risk registry (`packages/aigov/domains.py`): the maintainers' own taxonomy; keep it labelled so and assign no published
  identifier to a category (references come only through the rules among its controls). A state is derived from `CONTROLS`, never
  typed per category; a control names an existing test file or rule (a test checks) and none may exceed `CEILING` without an
  owner decision. Keep every dimension shown against its denominator, no single coverage figure, `operational_approval` UNKNOWN
  until an approval record exists, and the per-tenant "no such records sent". A changed row or control needs a new `REGISTRY_VERSION`.
- AI export (`packages/aigov/export.py`, owner decision of 2026-12-29): constant queries with named columns on the tenant
  connection, a window and `ROW_CAP` per file. Keep a cut file `complete: false` everywhere it is shown, keep `scope.json` naming
  what is left out, never add purpose text, a table or a column from a caller, and word a bundle as a copy at one moment, never
  as a record of activity or proof of origin. The history is the stored `exports` rows (kind `ai`); retention applies to them.
- Evidence custody (`packages/core/custody.py`) and continuity exercises (`packages/risk/continuity.py`): both tables are append-only.
  Only `copy_matches` is a pass, and only for the copy held here; "not held", "missing" and "never checked" are not. Open a held copy
  only at the stored path inside the tenant's evidence directory, word a hand-over as a person's statement, and keep a continuity
  result derived on read against the objectives stored with the record: never store a state, and never word "met" as a measurement.
- SARIF reader (`packages/connectors/sarif.py`): operator-supplied files only, allow-listed metadata (rule, level, file, line, suppression):
  never read a message, snippet, fix or fingerprint, never fetch, keep every result stored, skipped or rejected, and refuse a file above a
  limit instead of cutting it. `code_scan_imports`, `code_findings` and `backup_records` are append-only; "current" is the newest import,
  derived on read. A backup digest is `declared`, never verified, and no backup is opened. The bundled SARIF file is synthetic: keep it labelled so.
- Secret metadata (`packages/risk/secrets_meta.py`): names and dates only. Never add a column, field, route or log line for a secret's
  value, keep the refusal of a name that looks like one, connect no secrets store, and keep rotation and expiry derived on read.
  Vendor assessments (`packages/risk/vendors.py`): the state is derived from the newest assessment and never stored, an assessment needs
  at least one evidence source looked up on the tenant connection, its author never reviews it, a review happens once, and every state
  but `accepted` stays explicit. Never word an accepted assessment as a certification of the vendor.
- Access review (`packages/risk/access_review.py`): a decision is an append-only record about an authorization the inventory states;
  never let one remove or change an authorization, here or anywhere, and never word an authorization as use.
  Provenance (`packages/risk/provenance.py`): public signer keys only (same rules as machine credentials: no private key, small-order keys
  refused), verify the DSSE signature over the exact payload bytes with the `cryptography` library, store nothing of a refused envelope
  but the audit entry, keep only the allow-listed statement fields, and word `attested` as "a statement signed with a registered key names
  this digest", never as proof of a sound build or of what is installed. A component hash stays a statement.
- Component baselines (`packages/risk/baselines.py`) and firewall rule exports (`packages/risk/firewall.py`): append-only tables, drift and
  difference derived on read and never stored. Word drift as a difference, never a finding; operator-supplied rule lists only, allow-listed
  fields, refused whole when unreadable, the importer never approves, and never contact or write to a device or word a comparison as what
  a device enforces.
- Operator documents (`packages/connectors/opdocs.py`; `packages/risk/devices.py`, `labreports.py`, `classifications.py`): own JSON formats,
  never a fetch, refused whole when unreadable, allow-listed fields only (no user, serial, request, response, payload or proof), append-only
  tables, "current" derived on read and never replaced by an older export. Keep the lab report refusals (production target, no authorization
  reference) and the wording that the reference is the importer's statement; never add a probe, a scan or a file submission. A vendor
  verdict match raises no alert and feeds no score without an owner decision; "no longer reported" is never "fixed", no verdict is never clean.
- Encryption posture (`packages/risk/encryption.py`): requirement and statement are append-only records, the comparison is derived on read;
  never word a statement as measured and connect no key-management system. Exercise outcomes (`packages/risk/exercises.py`): approved
  exercises run elsewhere only (keep the refusal without an approval reference); never read a procedure, command or target detail, never
  correct or invent a technique identifier (`technique_in_bundled_list` is `None` when no list is loaded), link a control only by the exact
  reference the exercise states when one control carries it, and never word a reported gap as a control's status or as coverage or let it
  change or propose a rule.
- Unsigned-batch refusal (`packages/aigov/intake.py`, owner decision of 2026-12-29): a tenant setting, off by default, that only
  the unsigned route reads. Never turn it on for a tenant by default or from a signal, never let it reject a signed batch, keep the
  refusal storing nothing but its audit entry, and keep the warning when no collector key is active.
