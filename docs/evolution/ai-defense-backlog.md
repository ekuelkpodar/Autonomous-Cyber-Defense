# AI defense expansion: backlog

What is not built, so that nothing reads as done. Section numbers are the directive's. Updated 2026-12-29.

- Section 6 (frameworks): ATLAS versions are stored from operator files with quarantine, history and comparison.
  Not built: the newer ATLAS data layout and STIX; D3FEND and ATT&CK version history (they stay bundled subsets);
  case studies; a second-person step for putting a version in use. A tenant can state and review its own
  category-to-framework mappings; they cannot name ATT&CK or D3FEND records and are not in the export bundle.
- Section 7 (inventory): datasets, vector indexes, pipelines and inference endpoints are declared component kinds
  (metadata, version, digest, approval; nothing connects to them). No record kind for GPUs, sessions or goals. An
  agent is linked to an asset, not directly to a business service.
- Sections 8 and 9 (registry, coverage): the registry and the coverage read exist. A tenant can record an owner, a residual-risk
  rating or "not applicable" with a reason per category (one person's statement). Not built:
  stored promotions with evidence per tenant, coverage by asset,
  business service, control or time, an ATLAS matrix overlay.
- Sections 12 and 27 (detection): no statistical, graph or learned detector raises an alert, and none will without an
  owner decision per rule. Of 16 AI rules three raise alerts, ten stay in shadow and three are not evaluated for lack of inputs.
- Section 13 (budgets): a call budget and an optional rate per delegation. Token, cost, time and concurrency budgets are not built: no such records are received.
- Section 14 (retrieval): no vector index is connected; no index versions or staged replacement.
- Section 15 (memory): no memory tiers; memory records are metadata with a second-person review.
- Sections 17 to 19 (network science): AI records are not a layer of the network measures; no spectral or symmetry
  measure on AI graphs.
- Section 20 (risk): no AI risk dimensions or scoring.
- Section 21 (what-if): six scenario kinds on declared records (the sixth: one tool unavailable to one agent); nothing beyond them.
- Section 23 (incidents): the response stage is derived for incidents with a local containment. Not built: the wider
  state list for incidents in general (triaged, reopen), a response stage for anything else.
- Section 24 (actions): four actions exist (pause an agent, suspend a delegation, block one tool for one agent, hold an agent's requests for review). Not built:
  disable a tool for every agent (owner decision, AD-11), quarantine document, quarantine memory revision, spending limit, circuit breaker, restore memory revision,
  restore vector index. Quarantining a document or a memory revision needs an owner decision
  first: the autonomy table allows a containment only on a stored policy denial, and neither has one. A document can be
  revoked and a memory entry rolled back by a person today, outside the containment record.
- Section 25 (autonomy): the table exists and containment asks it. Evidence kinds other than a policy denial have no
  proposal path, so the lower rows are stated, not exercised by a workflow.
- Section 25/AEGIS-T2A: no adapter. The existing inert proposal export (0.2) is unchanged; interoperability is
  unverified because the other repository was not read.
- Section 26 (specialists): twenty entries, seventeen with a tested read-only handler. Most of the 40 named roles have no entry; none calls a model.
- Section 32 (tests): property tests cover the autonomy table, the decision and the what-if model (`tests/test_ai_whatif_properties.py`: a tool taken from one agent never costs more than the tool for everyone or the agent's pause; taking a record away never makes anything usable). Permissions are swept over every route (`tests/test_permission_sweep.py`: each handler starts with a permission check, eight named exceptions; a role without the permission is refused by that check in all 247 requests, and no tenant table changes). No route answers without a valid token, and fixed lists of hostile values in query parameters, path values and body fields cause no server error (`tests/test_parameter_sweep.py`); these are fixed lists. Request bodies are also drawn from each write route's own schema, under a path that names a record the tenant holds (`tests/test_body_properties.py`: 2,400 drawn requests in the suite, 71 of 82 write routes reached past their contract, another tenant's ids among the drawn values; random rounds of 8,000 found one defect on 2026-12-30, fixed: an alert triage that also named an incident stored the id without looking it up). Reads are drawn the same way (`tests/test_read_properties.py`: 2,000 GETs, 117 of 123 answered with a result; it found a server error for an empty filter value on `GET /ai/coverage/domains`, fixed). Importers get damaged copies of the bundled files (`tests/test_document_properties.py`: 20 importers, 1,200 documents; no defect found, also in 16,000 at random). The reference readers get damaged copies too (`tests/test_feed_properties.py`: KEV, NVD, EPSS, ATT&CK, D3FEND, OSV, framework file); that found readers that stopped a whole load on one malformed record, now fixed. A changed anchor file is never a pass (`tests/test_anchor_properties.py`; no defect found). The suite's draws are a fixed sample; `make hunt-anchors`, `make hunt-bodies`, `make hunt-reads`, `make hunt-documents` and `make hunt-feeds` draw at random. Not reached by it: eleven routes, among them quarantine (no such record in the test), the SBOM import (it takes a query parameter) and the risk scenario. Tenant isolation of AI reads is swept
  over every parameterless AI read the application declares (`tests/test_ai_isolation_sweep.py`; 39 reads, a tenant holding rows in
  17 AI tables); routes that name one record (reads and writes) are swept too, with every id the first tenant holds, and its rows are compared before and after; the proposal export by plan id is covered by an example test only (it answers "disabled" by default). Collection-level writes, and every other write and read of the application, are swept with another tenant's ids in `tests/test_reference_sweep.py` (ids in declared id fields, paths and id parameters; fields that take a name are swept for AI routes only). Event intake has a generated test (`tests/test_ai_intake_properties.py`: drawn sequences with repeats, conflicts and unreadable events, cut into batches at drawn points, against the same sequence one event at a time; repeating a sequence stores nothing). Decisions have one too (`tests/test_ai_decision_properties.py`: a repeat runs and charges nothing, a reused id decides nothing); it found two defects, both fixed (a second review per repeat; a repeat of the request that used the last budget call was denied). A pause has one as well (`tests/test_ai_containment_properties.py`: drawn requests while a pause is applied; the paused agent's are denied with no effect, budget, review or alert of the pause's own, another agent's are decided as in a tenant without the pause; the same for a suspended delegation, with requests under a grant derived from it and under another delegation). Both intake and decision tests check the audit trail as they go (one entry per decision, none for a refusal, the chain verifying after every drawn case); other audit writers are covered by example tests. One measured run at 10,000 agents and 1,000,000 events exists (one client, one machine; `docs/performance.md`); every parameterless AI read was swept there and three slow ones were fixed; four clients and the graph projection were measured too. Observed: the parallel edge sessions of the projection meet on nodes with very many relationships and are retried, as the writer is built to do (`docs/performance.md`); not optimized.
- Hidden characters: the console marks direction-control characters in stored text; the API and exports return text as stored, and zero-width or look-alike characters are not marked. Refusing such characters at intake would change what the API accepts and was not done.
- Baselines at a million decisions in the window take about a second to count them (`docs/performance.md`); a kept daily count would avoid it and was not built.
- RDF view at 10,000 agents: the request path refuses (by design), the script exports in 50 s, and a shapes check did not finish in 14 minutes (`docs/performance.md`).
- Silent row limits: rule evaluation, the component view and the baselines were fixed (`docs/performance.md`). The cloud account list says when it is cut at 500 accounts.
- Provider comparison (`/ai/vendors`): reads at most 5,000 agents and 2,000 reported pairs and says so when a cap is reached; it is not paged beyond that.
- Section 34 (documentation): `docs/ai-defense/` holds a page only for what works: containment, autonomy, taxonomy,
  framework versions, limitations.
