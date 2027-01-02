# AI defense expansion: progress

Read this first when resuming. Then `ai-defense-implementation-plan.md` for the next task.

## State

- Current phase: first vertical slice (section 39). Steps 1 to 14 and 22 to 24 existed at the baseline as separate
  capabilities; steps 15 to 21 (containment proposal, simulation, authorization, pause, restore, verification) are
  built (T6.1).
- Last completed tasks: T6.1 (local pause), T1.0 (the 24-step walk as one test), T1.1 to T1.3 (domain registry, coverage
  read, console view). The first vertical slice passes its acceptance test.
- Also done: T1.4 (stored versions of the ATLAS list; migration 0038) and T6.2 (response stage on the incident, coded
  disposition, close guard; migration 0039, head is now 0039).
- Also done: first part of T6.3 (suspending one delegation; migration 0040, head is now 0040; policy `ai-authz-2026.12.4`).
- Also done: T6.4 (autonomy table, asked by containment) and part of T9.1 (generated-input property tests).
- Also done: part of T3.1 (optional rate per delegation; migration 0041; policy `ai-authz-2026.12.5`), T1.6 (tenant-stated
  category mappings; migration 0042), part of T9.2 (scale run; collector coverage bounded; migration 0043, the head).
- Also done: sweep of all AI reads at 1,000,000 events; three reads bounded (migration 0044, the head).
- Also done: part of T7.1 (five specialists; registry `specialists-1.1`, 17 of 20 with a handler).
- Also done: generated tests of intake, decisions and requests during a pause, and isolation sweeps of every AI read
  and every AI route that names a record; defects found and fixed: a second review per repeat, a repeat denied for the
  budget's last call (policy `ai-authz-2026.12.6`), inventory compared against "the first 5,000" rows in rule
  evaluation and the component view, reads cut without saying so (`docs/performance.md`). Migration 0049 added decision time indexes, measured with a million decisions.
- Also done: sweeps over every route the application declares (`tests/test_permission_sweep.py`, `tests/test_parameter_sweep.py`):
  permission first, no answer without a valid token, no server error for fixed lists of hostile parameter, path and body
  values. They found no defect. Two browser safeguards added: the console shows direction-control characters in stored text
  as code points, and every answer but the API page carries a Content-Security-Policy.
- Also done: a sweep of every write with another tenant's record ids in its body and path (`tests/test_reference_sweep.py`).
  A third test in the file asks every GET of the application as another tenant (no defect found).
  `scripts/check_tenant_references.py` is a read-only operator check for such rows, and two catalog guards were added
  (`tests/test_tenant_reference_check.py`: unique indexes include the tenant; every tenant table has the one policy;
  the application role cannot change an append-only table).
  It found one defect outside the AI code, fixed: `POST /plans` stored another tenant's incident id (a foreign key is checked
  without row-level security) and answered an unknown one with a server error.
- Also done: generated request bodies over every write route (`tests/test_body_properties.py`, `make hunt-bodies`). A random
  round found the same kind of defect in `POST /agent-runs` (an alert triage that also names an incident), fixed.
  Reads are generated too (`tests/test_read_properties.py`, `make hunt-reads`); one server error found and fixed.
  Importers get damaged copies of the bundled documents (`tests/test_document_properties.py`, `make hunt-documents`); none failed.
  Reference readers likewise (`tests/test_feed_properties.py`, `make hunt-feeds`); several stopped a load on one malformed record, fixed
  (parser versions `feeds-1.2`, `osv-1.1`, `framework-atlas-1.1`). A changed anchor file is never a pass (`tests/test_anchor_properties.py`).
- Capability areas (user request of 2026-12-31, "more of the 77 planned"): 46 of 100 are fixture-only. Added 048 encryption posture (`packages/risk/encryption.py`) and 087/090 exercise outcomes (`packages/risk/exercises.py`), migration 0059. Before that: 43. Added 023 device compliance (`packages/risk/devices.py`), 032 and 086 lab reports (`packages/risk/labreports.py`) and 013 vendor classifications (`packages/risk/classifications.py`) over `packages/connectors/opdocs.py`, migration 0058. Before that: 39. Added 025 component baselines (`packages/risk/baselines.py`) and 017 firewall rule exports (`packages/risk/firewall.py`), migration 0057. Before that: 37. Added 041 access review (`packages/risk/access_review.py`) and 066 dependency provenance (`packages/risk/provenance.py`), migration 0056. Before that: 35. Added 049 secret metadata (`packages/risk/secrets_meta.py`) and
  068 vendor assessments (`packages/risk/vendors.py`), migration 0055; 031 imported SARIF results (`packages/connectors/sarif.py`,
  `packages/risk/codescan.py`) and 078 backup records (`packages/risk/backups.py`), migration 0054; 072 evidence custody chain (`packages/core/custody.py`) and
  079 continuity objectives with exercise records (`packages/risk/continuity.py`), both in migration 0053; 022 alerts from different origins on one asset (`packages/detection/crossref.py`),
  044 non-human identities with stated owners (`packages/risk/nonhuman.py`, migration 0052), 037 patch review queue,
  038 exposure per service, 074 reach of an incident (`packages/risk/exposure.py`, `patching.py`, `docs/exposure.md`), and 077 recorded
  against the existing restore drill. The AI subcapabilities stay tracked apart; areas 044, 051, 054, 055 were not relabelled from them.
  Rebuild the console (`make web-build`) before `make test-e2e` after a console change: the script reuses an existing build.
- Also done: more of T6.3: a third local containment, `block_agent_tool` (one tool for one agent; migration 0050;
  policy `ai-authz-2026.12.7`, autonomy `ai-autonomy-2026.12.2`, decision AD-11), with its own what-if kind
  `agent_tool_unavailable` (model `ai-whatif-1.2`). A fourth, `route_to_manual_review` (what would be allowed for one agent
  waits for a second person; migration 0051, the head; policy `ai-authz-2026.12.8`, autonomy `ai-autonomy-2026.12.3`, AD-12).
  Both are named as controls in the risk registry (`ai-domains-2026.12.4`; no figure changed).
- Also done: tenant statements per category (owner, residual risk, not applicable; migration 0046).
- Also done: part of T2.1 (three component kinds; migration 0045, the head) and a guard test on reads of `ai_events`.
- Next incomplete task: T4.x and T5.x wait for owner decisions (see the decisions file); the projection retries noted in
  `docs/performance.md` are an optional optimization. The rest of T6.3 (document and memory
  quarantine) needs an owner decision on what evidence supports one: the autonomy table allows a containment only on a
  stored policy denial. See the plan for order and the backlog for what is not built.

## T6.1 summary

- Migration 0037: `ai_containments` (row-level security; in the provision and isolation lists).
- `packages/aigov/containment.py`: catalog, propose, decide, withdraw, apply, release, verify.
- `packages/aigov/decide.py`: `Facts.agent_paused`, reason `agent_paused_by_containment`, `AI_POLICY_VERSION`
  `ai-authz-2026.12.3`. `service.resolve` reads the applied, unexpired containment.
- `apps/api/routes/ai_containment.py`: `/ai/containment` (list, get, actions, propose, decision, withdraw, apply,
  release, verify). Permissions `ai.containment.operate`, `.authorize`, `.verify`.
- Console: AI activity, Response review, Containment. AI export holds `containments.json`.
- Tests: `tests/test_ai_containment.py`; browser run extended.

## T1.0 to T1.3 summary

- `packages/aigov/domains.py`: 80 categories, controls with evidence, coverage derived on read; `GET /ai/coverage/domains`.
- Console: AI activity, Governance, Risk coverage. `tests/test_ai_domains.py`, `tests/test_ai_defense_slice.py`.
- No migration: the registry is a versioned file; nothing per tenant is stored.

## Commands

`bash <scratchpad>/up.sh` is session-local; in a new container: `service postgresql start`, `make neo4j`.
`make lint && make test && make test-security && make test-e2e`; console `cd apps/web && npm run build`;
schemas `.venv/bin/python scripts/export_schemas.py`.

## Limits to remember

- A pause constrains only requests sent to this service.
- Four local actions exist (pause, suspend a delegation, block a tool for one agent, hold for review); the catalog names
  the rest as not implemented.
- The section 41 report is `ai-defense-report.md`; update its figures when a full run changes them.
- Related repositories were not read (outside the session's access).
