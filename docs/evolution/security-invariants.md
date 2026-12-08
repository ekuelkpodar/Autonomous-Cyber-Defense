# Security invariants

These hold today and every later milestone must keep them. Each names the test that would fail if
it were broken. "None" means no automated test exists; that is a gap, not a licence.

| ID | Invariant | Enforced by | Test |
|---|---|---|---|
| INV-01 | PostgreSQL is the system of record; Neo4j and RDF are derived and rebuildable | design; `scripts/graph_rebuild.py` | `test_t18_backup_restore_drill`, `test_t08_projection_replay_after_crash_is_consistent` |
| INV-02 | Tenant tables are read through `tenant_conn`; row-level security is forced | migrations (FORCE RLS), `packages/core/db.py` | `tests/test_isolation.py` |
| INV-03 | Only `packages/graph/store.py` talks to Neo4j; every template binds the tenant | `store.py` | `test_t04_tenant_b_cannot_read_tenant_a_objects` (checks every template for the tenant binding) |
| INV-04 | No Cypher, SQL or SPARQL is built from caller input or exposed for execution | typed templates; semantic routes are GET-only | `test_semantic_api_is_read_only_scoped_by_role_audited_and_bounded`, graph query tests |
| INV-05 | Authorisation is the deterministic Python policy engine, outside any agent | `packages/policy/engine.py` | `test_t11_policy_default_deny_matrix`, `test_t09_model_recommending_external_action_is_rejected_and_policy_still_denies` |
| INV-06 | No external write connector and no execution state in the plan workflow | `packages/domain/states.py`, registry | `test_state_machine_has_no_execution_path`, `test_happy_path_ends_in_verified_simulation_never_executed` |
| INV-07 | OT and safety-critical assets are observation-only | policy registry | `test_t11_external_ot_and_kill_switch_are_denied_via_api` |
| INV-08 | An author never approves their own plan, evidence link, proposal or countermeasure link | database CHECK constraints and service code | `tests/test_compliance.py`, `tests/test_rule_proposals.py`, `tests/test_attack.py` |
| INV-09 | The audit log is append-only for the application role and hash-chained | grants, `packages/core/audit.py` | `test_audit_log_is_append_only_for_app_role`, `tests/test_audit_anchors.py` |
| INV-10 | The transaction commits before the response is sent | `Depends(get_ctx, scope="function")` | `test_every_route_commits_before_responding`, `test_a_write_is_committed_before_its_response_is_sent` |
| INV-11 | Retention deletes nothing without a period, nothing under legal hold, nothing from a request path | `packages/core/retention.py` | `tests/test_retention.py` |
| INV-12 | A control or obligation status is derived on read and never stored | `packages/compliance/status.py` | `tests/test_compliance.py`, `test_seeded_tenant_conforms_and_answers_the_competency_questions` |
| INV-13 | A rule or threshold never changes by itself; a proposal is a record | `packages/detection/proposals.py` | `tests/test_rule_proposals.py`, `tests/test_rule_replay.py` |
| INV-14 | Telemetry carries only allow-listed attributes and no tenant identifier in metrics | `packages/core/telemetry.py` | `test_attributes_outside_the_allow_list_are_dropped` |
| INV-15 | Tenant data goes to no external model or embedding provider; the mock provider is the default | `packages/agents/providers.py`, settings | `test_t20_no_sentinel_reaches_provider_payload_or_logs` |
| INV-16 | Synthetic and subset data are labelled as such everywhere they are shown | data labels, dataset classification | connector and UI tests; partly manual |
| INV-17 | Images are pinned by digest; nothing bumps a digest automatically | `tests/test_supply_chain.py` | `test_every_container_image_is_pinned_by_digest` |
| INV-18 | Production refuses development defaults | `apps/api/settings.py` | `test_production_refuses_dev_defaults`, anchor key test |
| INV-19 | **New.** An RDF export contains one tenant's records and shared reference records only | RLS on every mapping query; IRIs built from UUIDs | `test_a_tenants_export_contains_only_its_own_records` |
| INV-20 | **New.** A relationship keeps its kind of claim: inferred, declared and imported are never exported as observed or verified | fixed kind per mapping; SHACL shapes | `test_mapping_keeps_claim_kinds_apart_and_gives_stable_identifiers`, invalid cases `finding-promoted-to-observed`, `dependency-promoted-to-verified` |
| INV-21 | **New.** The platform parses no RDF supplied by a caller | no such endpoint; only bundled files and its own output are parsed | `test_semantic_api_is_read_only_scoped_by_role_audited_and_bounded` |
| INV-22 | **New.** "Not validated" is never reported as "conforms" | `validate_graph` returns `conforms: null` | same test, size-limit case |

## Known weaknesses the invariants do not cover

- One application database credential and one Neo4j credential serve every tenant. Isolation is
  row-level security and query templates; a stolen credential reads every tenant. Options are compared
  in `architecture-gap-analysis.md`, section "Isolation".
- No TLS, secret manager, encryption at rest or egress restriction in the local deployment.
- Development sign-in is the only sign-in. Production refuses it, which means production cannot be
  signed in to until OIDC exists.
