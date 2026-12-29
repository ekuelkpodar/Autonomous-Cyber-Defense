# AI defense expansion: progress

Read this first when resuming. Then `ai-defense-implementation-plan.md` for the next task.

## State

- Current phase: first vertical slice (section 39). Steps 1 to 14 and 22 to 24 existed at the baseline as separate
  capabilities; steps 15 to 21 (containment proposal, simulation, authorization, pause, restore, verification) are
  built (T6.1).
- Last completed task: T6.1, local pause of an agent.
- Next incomplete task: T1.0, one automated walk of all 24 steps; then T1.1 to T1.3 (registry and coverage, step 23).

## T6.1 summary

- Migration 0037: `ai_containments` (row-level security; in the provision and isolation lists).
- `packages/aigov/containment.py`: catalog, propose, decide, withdraw, apply, release, verify.
- `packages/aigov/decide.py`: `Facts.agent_paused`, reason `agent_paused_by_containment`, `AI_POLICY_VERSION`
  `ai-authz-2026.12.3`. `service.resolve` reads the applied, unexpired containment.
- `apps/api/routes/ai_containment.py`: `/ai/containment` (list, get, actions, propose, decision, withdraw, apply,
  release, verify). Permissions `ai.containment.operate`, `.authorize`, `.verify`.
- Console: AI activity, Response review, Containment. AI export holds `containments.json`.
- Tests: `tests/test_ai_containment.py`; browser run extended.

## Commands

`bash <scratchpad>/up.sh` is session-local; in a new container: `service postgresql start`, `make neo4j`.
`make lint && make test && make test-security && make test-e2e`; console `cd apps/web && npm run build`;
schemas `.venv/bin/python scripts/export_schemas.py`.

## Limits to remember

- A pause constrains only requests sent to this service.
- Only `pause_agent` exists; the catalog names the rest as not implemented.
- Related repositories were not read (outside the session's access).
