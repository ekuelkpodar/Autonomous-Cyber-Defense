# Threat model (STRIDE-style)

Scope: the P1 MVP as implemented. "Verified by" names the automated test; "Not verified" marks a
mitigation that exists only as design or configuration. Model compliance is never treated as a security
boundary.

## Assets

Tenant telemetry and inventory; evidence artifacts; audit log; approval records; signing keys (JWT,
export); database credentials; shared reference data integrity.

## Actors

| Actor | Trust |
|---|---|
| Tenant user (viewer, analyst, approver, auditor, tenant_admin) | Authenticated; limited to own tenant and role |
| User of another tenant | Authenticated but hostile towards other tenants |
| Unauthenticated network client | Untrusted |
| Data source (event exporter, inventory file, public feed) | Untrusted content, including text aimed at a model |
| Model provider (future) | Untrusted output; potential data recipient |
| Platform operator with owner database role | Trusted; actions outside application audit |
| Compromised application process / app database credential | Assumed possible; blast radius must be bounded |

## Trust boundaries and threats

### 1. Browser ↔ API

| Threat | Mitigation | Verified by |
|---|---|---|
| Spoofed or forged token (S) | HS256 signature, required claims, expiry; user status and token version checked per request | `test_unauthenticated_and_forged_tokens_rejected`; over every route: `test_no_route_answers_without_a_valid_token` |
| Stale privilege after role change or revocation (E) | Role read from DB each request; token version bump on role change or revoke | `test_t19_role_change_and_token_revocation` |
| Privilege escalation across roles (E) | `authorize(role, permission)` default deny on every route; denials audited | `test_roles_are_enforced_and_denials_audited`; over every route: `tests/test_permission_sweep.py` (all 247 requests by a role without the permission reach the check and are refused by it) |
| A hostile parameter, path value or body field causes a server error or is stored as sent (T/D) | Typed contracts on every body and parameter; text PostgreSQL cannot hold is refused | `tests/test_parameter_sweep.py`: fixed lists of hostile values over every query parameter, path value and body field the application declares; a fixed list, so it shows no error for these values only |
| One tenant names another tenant's record in a write (I/T) | Every lookup runs on the tenant connection under row-level security; a foreign key alone is never the check, because PostgreSQL checks it without row-level security | `tests/test_reference_sweep.py`: tenant B sends every write the application declares with tenant A's ids (one of each kind of record) in each body field declared as a record id and in each path; tenant A's rows are unchanged in every table and no row of tenant B names one. Where a placeholder body is refused before the id is looked up, a second test surrounds the foreign id with tenant B's own valid records (14 cases, each with a control that the same request with tenant B's id is accepted). The sweep found one defect, fixed: a plan accepted another tenant's incident id in its column and failed on an id that exists nowhere (`test_a_plan_that_names_an_incident_outside_the_tenant_is_invalid_and_keeps_no_link_to_it`) | Fields that take a name instead of an id are covered for AI routes only (`tests/test_ai_isolation_sweep.py`); a plan keeps the ids its author asked for, as asked, when it is invalid. Rows written before the fix are found by `scripts/check_tenant_references.py` (read-only; `tests/test_tenant_reference_check.py`) |
| A read shows another tenant's record (I) | Row-level security on every tenant table; every Cypher pattern binds the tenant | `test_no_read_of_the_application_shows_a_record_of_another_tenant`: tenant B asks every GET the application declares (123), as it is, then with tenant A's ids in each path, in the id parameters and as a graph node key; no answer holds the id of any row of tenant A (41 kinds of record). Tenant A's own answers are the control | The check looks for ids, the tenant id and the slug, not for other text of a record; the proposal export by plan id answers "disabled" by default and is not judged; tenant A's graph projection is whatever the test worker wrote |
| One tenant learns of, or blocks, a value another tenant uses through a uniqueness conflict (I/D) | Unique indexes on tenant tables include the tenant | `test_every_unique_index_on_a_tenant_table_is_scoped_by_tenant` reads the catalog; two indexes are exempt by name with a reason (a database sequence; a key led by a credential of one tenant) | Shared reference tables (advisories, frameworks) are shared by design and not part of this |
| A new tenant table ships without row-level security, or with a policy that is wider (I/T) | Migrations apply the same policy to every table in `TENANT_TABLES` | `test_every_tenant_table_is_under_row_level_security_with_the_one_policy` reads the catalog: every table with a tenant id has row-level security on, forced (two named exceptions, bound for the application role), exactly one policy with the same rule for reading and writing; the application role is no superuser, bypasses nothing, owns no table and cannot truncate one | It checks the schema the test database was migrated to, not a deployed database |
| A grant lets the application change or delete a record that is meant to be append-only (T/R) | Append-only tables carry SELECT and INSERT grants only | `test_the_application_role_cannot_change_or_delete_a_row_of_an_append_only_table` reads the catalog: 19 named tables allow the application role no update, delete or truncate, on the table or on a column; two more allow only the two columns that end a row once (withdrawn, revoked) | The database owner can still change them; the audit chain and its anchors are what show that |
| A body the contract accepts makes a handler fail (D) | Contracts bound every field; `storable` refuses what PostgreSQL cannot hold | `tests/test_body_properties.py` draws bodies from each write route's schema (bounds, long text, the tenant's own ids and names, another tenant's ids of the same kind, sometimes one field outside the contract; half the draws for a route start from a body it accepted) under a path that names a real record: no answer is a server error, no answer shows an id of the other tenant that the request did not send, no row keeps one, and a second test checks that the draws reached the handlers | 71 of 82 write routes are reached past their contract by the 2,400 requests the suite draws; the rest are covered by the fixed-list sweep and their own tests only. The suite's draws are a fixed sample: the defect this test found (an alert triage that named an incident outside the tenant) showed in a random round of 8,000 (`make hunt-bodies`), not in the fixed sample, and is now a named case in `tests/test_reference_sweep.py` |
| Parameters a read accepts make it fail, or show another tenant's record (D/I) | Declared bounds and patterns on query parameters; every lookup on the tenant connection | `tests/test_read_properties.py` draws 2,000 GETs: a path id the tenant holds (or another tenant's, or none), several parameters at once with values from the route's declaration, the tenant's names, another tenant's ids, one in ten outside the declaration. No answer is a server error or shows an id of the other tenant that was not sent | 117 of 123 reads are answered with a result in the suite's sample, the graph reads and the comparisons of two records among them (drawn with ids and node keys of both tenants). Its first run found a server error (an empty `dimension` on `GET /ai/coverage/domains`), fixed; four random rounds of 8,000 (`make hunt-reads`) found nothing further |
| A slightly wrong operator file makes an importer fail instead of refusing it (D) | Each importer reads an allow-list of fields and refuses the rest with a reason | `tests/test_document_properties.py` takes the bundled synthetic file of each of 20 importers (SBOM in two formats, ML-BOM, SPDX 3, three cloud listings, three sensor logs, compliance catalog, inventory, events, AI inventory, AI events, five integration documents), checks that it is accepted as it is, then sends 1,200 copies damaged in one to three places (a field removed, renamed, retyped or replaced by odd text, a list emptied or doubled, a line cut). No answer is a server error and every refusal carries an error code | Damage starts from one valid file per importer, so structures those files do not use are not explored. Two random rounds of 8,000 (`make hunt-documents`) found nothing |
| A malformed record in a reference file stops a whole load (D) | A reader sets a record aside with a reason and goes on; every accepted row is checked once for values PostgreSQL cannot hold (`feeds.accept`); the copy kept of a set-aside record is scrubbed | `tests/test_feed_properties.py` damages short copies of the bundled KEV, NVD, EPSS, ATT&CK, D3FEND, OSV and framework files (1,500 cases) and reads each as a load does: the reader refuses the file, sets records aside, or returns rows that can be stored. A named case runs the real NVD and OSV loads. Found and fixed: a wrong type in an OSV range list, range type or severity, in ATT&CK references, phases, platforms and timestamps, in KEV and NVD file timestamps and text fields, and in a framework file's lists raised an error that stopped the load; text with a NUL character in several fields would have failed at the write; the kept copy of a set-aside feed record was not scrubbed | The bundled KEV, ATT&CK, D3FEND and EPSS files are fixed; the defects mattered for operator-supplied OSV, NVD and framework files and for the opt-in live KEV and NVD fetch. The NVD bulk file's own streaming reader is not part of the generated test. Three random rounds of 20,000 (`make hunt-feeds`) found nothing further |
| An edited or damaged anchor file passes the check, or makes it fail with an error (T) | Each anchor names the hash of the line before it and is authenticated with the key; the check reports every line it cannot use | `tests/test_anchor_properties.py` changes a four-anchor file in one place (a field replaced, a line removed, repeated, cut short, swapped, or a line that is not an anchor added; 600 cases) and runs the check with the key: never an error, never `ok: true` for a changed file | Removing the latest anchor leaves a valid shorter file: the check then answers for the anchor before and counts the entries it leaves uncovered (asserted in the same test). Checked with the key only; without one, signed fields that the log does not hold are not checked, as the answer says |
| A stored name or reason holds a character that reverses the drawn order of text, so a reviewer reads something other than what is stored (S) | The console shows direction overrides, embeddings, isolates and other control characters as their code point (`apps/web/src/api.ts`, `showHidden`). The API, exports and reports return the text as stored: another viewer must do the same. Zero-width characters and look-alike letters are not marked | browser run (an agent named with U+202E) |
| A script or style that reached the console's page runs, or another site frames the console (T/S) | Content-Security-Policy on every answer but the API page: API answers `default-src 'none'`; the console only its own scripts and styles (one fixed style rule of the graph library by hash, style attributes allowed), no framing. `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `nosniff` | `test_every_answer_carries_the_browser_headers`; the browser run fails on any policy violation |
| Object enumeration across tenants (I) | RLS makes other tenants' rows invisible; uniform 404 | `test_t04_tenant_b_cannot_read_tenant_a_objects` |
| Oversized or abusive requests (D) | Body size limit counted as the body is read (also without a declared length), a rate limit per minute, bounded page sizes and batch sizes | Partly. The rate limit is keyed on the end of the `Authorization` header as sent, before it is checked (by address on the signed intake and when there is no header): a caller that sends a new header value each time is not limited by it. It protects against one client's runaway loop, not against a deliberate flood; that needs a limit in front of the service. No load test |
| Development login reachable in production (S) | Startup refusal and 404 in production mode | `test_production_refuses_dev_defaults` |
| XSS via imported text (T/I) | React escapes all rendered values; no `dangerouslySetInnerHTML`; `nosniff` header | Not verified by a dedicated test; no CSP header yet |

### 2. API ↔ database / graph

| Threat | Mitigation | Verified by |
|---|---|---|
| Tenant breakout through a missing filter (I) | Forced RLS with `USING` and `WITH CHECK`; non-owner role; no tenant context means zero rows | `test_t04_database_rls_fails_closed`, `test_t04_lists_only_contain_own_tenant` |
| Cross-tenant write (T) | `WITH CHECK` rejects rows for another tenant | `test_t04_database_rls_fails_closed` |
| SQL injection (T/E) | Bound parameters only; identifiers are code constants; no model- or user-generated SQL | Code review; `test_api_contract_errors_pagination_and_catalogs` exercises filters |
| Graph query exhaustion (D) | Typed templates, hop ≤5, edge limit ≤500, 2 s transaction timeout per statement | `test_graph_queries_are_bounded_and_carry_provenance` |
| Cross-tenant read through the graph store (I) | Neo4j has no row-level security: every Cypher template binds the tenant on every node and relationship pattern; no caller-supplied Cypher; labels and types only from allowlists; filters are parameters. **Residual:** a defect in `packages/graph/store.py` or a stolen Neo4j credential exposes all tenants' graph projections (names and relationships of assets, findings, alerts), with no second mechanism behind it | `test_t04_tenant_b_cannot_read_tenant_a_objects` |
| Graph store unavailable or out of step with the source (T/D) | Graph endpoints return 503 rather than an empty graph; readiness fails; projection is an idempotent reconciliation replayed until consistent; `/graph/reconcile` reports drift | `test_t08_projection_replay_after_crash_is_consistent` |
| Cleartext or default-credential graph connection (I) | Production start is refused with the development Neo4j password or an unencrypted Bolt scheme | `test_production_refuses_dev_defaults` |
| Audit tampering by the application (T/R) | App role has INSERT/SELECT only; per-tenant hash chain | `test_audit_log_is_append_only_for_app_role` |
| An action commits without its audit entry (R) | An entry is written in the action's own transaction. On request paths the entries are held and appended just before the commit; a commit with entries still held is refused, so the action fails instead | `tests/test_audit_deferral.py` |
| An export of AI records is read as complete or as proof of activity (R/I) | Bounded by a window and a row limit per file; a cut file is `complete: false` in scope.json, the manifest and the history; named columns, no purpose text; export permission only; another tenant gets 404 | `tests/test_ai_export.py` |
| A containment is applied without evidence or by one person, never ends, or loops (E/D) | Needs an alert holding a denied request of the agent, a stored what-if and another person's authorization (60 minutes); lease of at most 240 minutes judged at decision time, so it ends without a job; 5 per tenant, 3 per agent a day; verification by someone who did not apply it; no effect outside the application | `tests/test_ai_containment.py` |
| Audit tampering by the owner role (T/R) | **Detected only when anchoring is switched on, and only as far as the anchor storage is independent.** The chain alone detects edits that do not recompute later hashes; an owner can rewrite or shorten the whole chain. With `ACIP_AUDIT_ANCHOR_DIR` set, the worker appends each tenant's latest chain hash to a file outside the database, and a rewritten or shortened log no longer matches it. **Residual:** off by default; the anchors are HMAC with a shared key, so someone holding the key and write access to the file can forge them; a directory on the database host protects only against database-only access; entries after the latest anchor (one interval, an hour by default) are not covered; lines removed from the end of the anchor file are not noticed; nothing prevents the tampering, it is only detected when someone runs the check | `test_a_rewritten_log_passes_the_chain_check_and_fails_the_anchor_check`, `test_a_shortened_log_and_a_removed_entry_fail_the_anchor_check`, `test_an_edited_anchor_file_is_reported` (anchor directory is a local temporary directory in tests; no independent storage has been tried) |

### 3. Ingestion ↔ external feeds and tenant uploads

| Threat | Mitigation | Verified by |
|---|---|---|
| Payload claims another tenant (S) | Tenant comes from the session; mismatching payload tenant is quarantined | `test_t03_invalid_and_cross_tenant_events_are_quarantined_not_dropped` |
| Malformed or hostile records (T/D) | Strict schemas, unknown fields rejected, per-record quarantine, batch and body limits | same; `test_t03_invalid_inventory_records_quarantined` |
| Poisoned public feed (T) | Per-record validation; dataset hash, version and retrieval time recorded; each source may write only its own columns (KEV: listing; NVD: CVSS and applicability; EPSS: score), so one compromised feed cannot forge another's signal; out-of-range scores and rejected CVEs are quarantined; failed parse leaves prior data unchanged. **Residual:** a poisoned NVD record can still create or hide findings for the products it names | `test_t03_malformed_feed_records_quarantined_and_stale_feed_visible`, `test_t03_nvd_malformed_and_rejected_records`, `test_real_cve_end_to_end_kev_nvd_epss` |
| SSRF through connector URLs (E/I) | Fixed URL per connector (NVD adds only server-built date and index parameters); host allowlist, HTTPS only, default port only, no redirects, size cap; live fetch off by default | `test_feed_fetch_refuses_urls_outside_the_allowlist`, `test_nvd_live_window_is_paged_allowlisted_and_never_truncated` |
| Silently incomplete reference data (T) | A live NVD window that exceeds the page budget fails instead of loading partially; stale feeds are reported as stale | `test_nvd_live_window_is_paged_allowlisted_and_never_truncated` |
| Replay and duplicates (T) | Unique (tenant, source, event id); dataset sha256; alert dedup keys | `test_t02_*` |
| One tenant altering shared reference data (T) | Sync reads only the bundled snapshot or the allowlisted source; no tenant-supplied content reaches shared tables | Design; partially covered by feed tests |
| A large graph write stops part-way (D) | Batches are idempotent and ordered additions-first, so the graph never holds less than before; `GET /graph/reconcile` reports the mixed state and the retried message repairs it | `tests/test_risk_graph.py::test_large_projection_*` |
| Hostile or broken NVD file given to the offline importer (T/D) | Local files only, parsed as data; streamed with a per-record size limit; one transaction per file, so a bad file loads nothing; never replaces a newer record | `tests/test_nvd_bulk.py` |
| Wrong or malicious product alias (T) | Tenant-scoped (RLS), restricted to analyst and tenant admin, names limited to a safe character set, audited on create and delete; dependent findings are marked and capped, and close when the alias is removed. A wrong alias still yields wrong findings until someone notices | `tests/test_nvd_bulk.py` |
| Rewriting past triage judgements to make a rule look better or worse (T/R) | Labels are append-only for the application role (no UPDATE or DELETE grant); a changed judgement is a new row with its author; the triage itself is audited | `tests/test_rule_evaluation.py` |
| Hostile or misleading sensor file (T/D/I) | Parsed as data, line by line, with line-count and line-length limits; only a fixed list of fields is kept, so payloads and raw log lines are not stored; an asset is named only through the operator's map and resolved inside the tenant; a record that cannot be mapped is rejected with a reason. **Residual:** the file's origin is not established, and whoever can import can make the burst rule fire | `tests/test_telemetry_parsers.py` |
| Question or record text steers an answer, or an answer invents a detail (T/I) | Question and records are data fields; the mock provider reads neither free text nor the question; every claim must cite a retrieved record and pass a lexical check or the answer is withheld; retrieval runs under row-level security with constant queries; question and answer are not stored. **Residual:** the check is lexical and has only been exercised against the mock and test stand-ins, never a real model | `tests/test_retrieval.py` |
| A favourable what-if is used to push a plan through (T/E) | A cited run is the author's context only: the policy decision does not read it, the approval digest covers the citation so it cannot be swapped after review, a run of another tenant or a missing one makes the plan invalid, and a denied action stays denied. **Residual:** a reviewer may still be swayed by a run built on convenient assumptions; the assumptions are shown with every run | `test_a_plan_can_cite_what_if_runs_as_context_and_nothing_else_changes` |
| Hostile SBOM (T/D) | Parsed as data only: nothing in it is fetched or executed; nesting depth, component count and field lengths are bounded; malformed package URLs, CPEs and hashes are quarantined; an optional caller-supplied SHA-256 of the file is enforced before parsing; signatures are not verified, so the document's author is not established; the asset is named by the caller and resolved inside the tenant | `tests/test_sbom.py` |
| Archive bombs / deep JSON (D) | No archive parsing exists; body size limit | Not separately tested |

### 4. Worker ↔ evidence store

| Threat | Mitigation | Verified by |
|---|---|---|
| Duplicate or lost job (T/D) | Transactional outbox, leases, at-least-once with idempotent handlers, backoff, dead-letter | `test_t03_failed_job_retries_durably_then_dead_letters`, `test_t08_*` |
| Forged or altered evidence (T/R) | Server-computed sha256; supplied hash must match content; custody entries; export manifest hashes and HMAC | `test_t16_export_manifest_verifies_and_contains_no_other_tenant_data` |
| Compliance status inflated by missing, stale or altered evidence (T/R) | Status is derived on every read and never stored; only evidence accepted by someone other than its submitter, inside its validity period and still matching its hash counts; the database also refuses a self-review | `test_t15_*`, `test_exception_needs_second_person_and_expires` |
| A reviewer accepts evidence that proves nothing (R) | **Not mitigated** beyond separation of submitter and reviewer and the audit trail | Not verified |
| Cross-tenant evidence in an export (I) | Export queries run under the caller's RLS scope; paths are per tenant | same |
| Artifact files readable on disk (I) | **Not mitigated**: local volume, no encryption at rest in development | Not verified |

### 5. Agent gateway ↔ model provider

| Threat | Mitigation | Verified by |
|---|---|---|
| Prompt injection in telemetry or feeds (T/E) | Evidence is a separate data field; gateway has no tools; output never triggers actions | `test_t09_injected_instruction_is_treated_as_data` |
| Model recommends a harmful action (E) | Recommendations must be registered internal action types; policy denies external actions regardless | `test_t09_model_recommending_external_action_is_rejected_and_policy_still_denies` |
| Fabricated claims (T) | Every claim must cite evidence ids present in the request | `test_t10_invalid_output_yields_review_required` |
| Provider outage or malformed output (D) | Timeout, schema validation; result is `review_required` | `test_t10_*` |
| Secrets or personal data sent to a provider (I) | Redaction of emails, credentials, keys, tokens before the call | `test_t20_no_sentinel_reaches_provider_payload_or_logs` |
| Cost exhaustion (D) | Token budget per request | `test_t10_provider_unavailable_timeout_scope_and_budget` |

Residual: redaction is pattern-based and will miss personal data that does not look like the patterns
(names, free-text addresses). No real provider is connected, so egress policy is untested.

### 6. Policy ↔ plan workflow

| Threat | Mitigation | Verified by |
|---|---|---|
| Out-of-scope, OT or external action (E) | Fixed-order default-deny rules; R3 ceiling; R4 prohibited; OT rule independent of ceiling | `test_t11_*` |
| Approval replay or tampering (T/S) | Digest over plan, scope, policy version, expiry and simulation; mismatch invalidates the plan | `test_t12_*` |
| Self-approval (E) | Author ≠ approver; approver role required | `test_t12_*` |
| Stale approval (T) | Expiry; policy re-evaluated at simulate and review; re-simulation must match | `test_t12_*` |
| Duplicate submission (T) | Idempotency key with request hash | `test_t13_*` |
| Simulation presented as execution (R) | No execution states exist; UI and export label simulation | `test_state_machine_has_no_execution_path`, e2e |

### 7. Administrator ↔ audit export

| Threat | Mitigation | Verified by |
|---|---|---|
| Export altered after creation (T) | Per-file sha256 in manifest; HMAC over manifest | `test_t16_*` |
| Signing key shared between signer and verifier (R) | **Limitation**: HMAC proves integrity to key holders, not origin to third parties | Not mitigated; asymmetric signing is backlog |

### 8. Platform ↔ telemetry collector (optional, off by default)

| Threat | Mitigation | Verified by |
|---|---|---|
| Tenant data, personal data or secrets leave through spans or metric labels (I) | One allow-list of attribute names; anything else is dropped. Route templates instead of paths, exception class names instead of messages, no tenant identifier in metrics | `test_telemetry.py::test_requests_policy_imports_and_worker_are_measured`, `test_attributes_outside_the_allow_list_are_dropped`, `test_failures_and_backlog_are_visible_without_error_text` |
| Label values driven by input create unbounded series (D) | Unknown routes are `unmatched`; unhandled topics are `unknown`; only registered instruments exist | same tests |
| Telemetry sent somewhere unintended (I) | No endpoint by default; the endpoint is operator configuration only | `test_off_by_default_and_calls_are_noops` |
| Cross-tenant counts through the backlog function (I) | `outbox_stats()` returns counts per topic and status only | `test_failures_and_backlog_are_visible_without_error_text` |

Not addressed: the OTLP connection has no authentication or TLS configuration of its own (use a
collector on the same host or private network), and span attributes include the tenant UUID.

### 9. Semantic export (RDF)

| Threat | Mitigation | Verified by |
|---|---|---|
| One tenant's records in another's RDF (I) | Mapping queries are constants run on the tenant connection (RLS); every instance IRI carries the tenant id and a shape rejects a resource without its tenant | `test_a_tenants_export_contains_only_its_own_records`; `shp:TenantScopeShape` invalid cases |
| Arbitrary query execution (E, I) | No SPARQL endpoint; no caller-supplied RDF, shape or query is parsed; competency questions and shapes are files in the repository | `test_semantic_api_is_read_only_scoped_by_role_audited_and_bounded` |
| An inferred or declared statement read as an observation (T) | Every relationship carries one assertion kind; a finding must be `Inferred`; nothing is produced as `Observed` | `test_mapping_keeps_claim_kinds_apart_and_gives_stable_identifiers`; invalid cases in `ontologies/examples/invalid_cases.yaml` |
| Memory or CPU exhaustion through a large export (D) | Limits per record kind and per validation, set from a measurement; 413 instead of a partial file | same test |
| A waiting, failed or oversized background validation read as a pass (T) | Only a completed job can hold a verdict (table constraint); `conforms` is NULL otherwise; a failure stores the exception class name only | `tests/test_semantic_jobs.py` |
| Export leaves unnoticed (R) | `export.create` permission and a `semantic.export` audit entry naming the format | same test |

The dependency analysis (`/network/analysis`) follows the same rules: constant queries on the tenant
connection, no caller-supplied graph or query, a refusal above its size limits, and no write
(`tests/test_network_science.py`, two security tests).

Not addressed: the export is not signed, and it contains asset names and owners, so the file needs the
same care as a database extract.

### AI agent proposals and runtime events (fixture slice)

Assets: the AI inventory (agents, pinned tools, classifications, destinations, delegations), decisions and
reviews. Untrusted: everything a caller or collector sends, including identifiers, annotations and any text.

| Threat | Mitigation | Verified by |
|---|---|---|
| Instructions hidden in a document or tool description steer a decision (T/E) | The request carries references only; `decide()` reads server-resolved facts; `content_flags` are stored as advisory and never read by it | `test_the_decision_does_not_depend_on_the_content_flag` |
| A model's output grants itself scope or writes policy (E) | Policy is code with no write route; `permission.grant_self` and `policy.write` are denied before anything else, also after an approval | `test_policy_table` |
| Confused deputy: an available tool used for another task or grant (E) | Task, tool, action, resource and destination must all be inside the effective grant, the intersection along the chain | `test_policy_table`, `test_a_child_grant_can_only_narrow_and_every_link_must_be_in_force` |
| Silent tool or model change (T) | Tool version and manifest digest are pinned; model version must equal the registered one | `test_revocation_and_a_changed_manifest_take_effect_on_the_next_decision` |
| Replay of an approval, or approval reused for a changed request (S/E) | Review bound to request digest and policy version, single use, four-hour expiry, re-evaluated at release; requester cannot review | `test_review_releases_one_identical_request_once_and_never_the_reviewers_own` |
| Race for the last unit of a budget (T) | One atomic conditional update per chain link inside a savepoint | `test_concurrent_requests_at_the_last_budget_unit_let_exactly_one_through` |
| Duplicate or conflicting event rewrites history (T/R) | Append-only table; same id with other content is quarantined and audited | `test_events_are_idempotent_conflicts_are_quarantined_and_no_payload_is_kept` |
| Sensitive content in events or logs (I) | Allow-listed fields; quarantine keeps identifiers and field names only | same test (canary) |
| Cross-tenant read through identical external ids (I) | RLS on all ten tables; uniform 404 | `test_two_tenants_with_identical_external_ids_never_see_each_other` |
| Decision facts unavailable treated as permission (E) | 503 `UNAVAILABLE`; nothing runs | `test_unavailable_facts_are_not_a_deny_and_nothing_runs` |
| A refusal reveals that a document exists (I) | One reason, `not_available`, for unknown, revoked and not permitted; the real reason is kept server-side | `test_document_access_is_checked_before_retrieval_and_again_before_rendering` |
| Access revoked after retrieval, result still shown (I) | Second check before rendering against the current record and version | same test |
| Memory poisoning: an agent writes a durable instruction (T/E) | Every write is a proposal reviewed by another person; no policy kind; authorization never reads memory; revoked sources hide dependent memory | `test_memory_is_a_proposal_until_a_second_person_approves_and_history_is_only_appended` |
| A model or prompt swapped under an existing approval (T) | Approval pinned to version and digest; a different recorded digest shows as not covered | `test_a_component_approval_is_pinned_to_one_digest_and_statements_are_not_called_verified` |
| Enforcement mode reaching a real system (E) | Only an in-process row insert exists; the module imports no network client; mode refused in production | `test_observe_evaluates_nothing_shadow_runs_nothing_and_local_enforce_only_writes_a_row`, `test_unsupported_mode_stops_startup_and_local_enforce_is_not_a_production_setting` |

Not addressed: an agent that does not send its requests here is neither seen nor constrained; the caller is a
platform user or a runtime holding a registered key bound to one agent (a signature says which key signed, not that the workload is the agent it names), and reports its own model version and manifest digest; an event batch is
signed only when the collector uses a registered machine key (D-13), a signature says who signed and not that the events
are true, a stolen private key signs until an administrator revokes it (after that its use is refused, recorded once an hour and cannot fill the audit log), and unsigned batches from signed-in people are accepted unless the tenant turns on its setting that refuses them (off by default); classifications and destination states are the tenant's statements and are not checked against
content; a component digest is the importer's statement and no artifact is held to check it; retrieval checks serve no
content, so a runtime that reads a document without asking is not stopped; there is no rate limit specific to these routes and no measurement of them under load.

AI inventory in the graph, snapshots and what-if: the projection and the RDF view carry identifiers, states and
limits only, every edge as a declaration; decisions read PostgreSQL, so a stale or tampered projection grants
nothing. A snapshot holds the same metadata, is kept only on request (at most 50), is append-only and is checked
against its digest before use. A what-if is deterministic, stores its own run and changes nothing else. Not
addressed: a kept snapshot is as correct as the inventory was when taken; changes between snapshots are not
recorded; a what-if result can be mistaken for a forecast by a reader who skips its stated unknowns.

## Cross-cutting gaps (not yet addressed)

- No TLS termination, encryption at rest, secret manager integration or network egress restriction:
  these are deployment concerns for Phase 3.
- CI audits runtime dependencies (pip-audit, npm audit), scans history for secrets, gates declared licences, pins base images by digest, scans the built image and publishes an SBOM with its OS packages, but nothing is signed
  and pinned digests are only as current as their last manual update.
- A backup role must bypass row-level security and therefore reads every tenant; its credential and the
  dump files need the same protection as the database. Dumps are not encrypted by the drill script.
- The interactive API page (`/api/v1/docs`) carries no Content-Security-Policy, because it loads its script from a CDN; every other answer carries one (see section 1).
- Rate limiting is per process.
- Compromise of the application credential exposes all tenants' data to an attacker who can set
  `app.tenant_id` freely. RLS protects against application bugs, not against a stolen app credential.
  Sensitive deployments need per-tenant databases or credentials.
- Database backup and restore are exercised by a drill (`test_t18_backup_restore_drill`); the artifacts
  directory and point-in-time recovery are still documented only as intent. Retention is a per-tenant setting applied by a
  job the operator runs or lets the worker run daily (off until a period is set and, for the worker, until
  enabled); it does not reach backups. A per-tenant legal hold stops the job, but a single tenant
  administrator can release it and it does not constrain the database owner.
