# AI agent governance (first slice)

Status: **fixture-only**. Everything described here was built and tested on synthetic records. It has not
been connected to a real agent, model, tool or sensor, and it is not a production control.

This part of the platform answers, for an AI agent a tenant has registered:

1. which agent acted, for whom, with which model version, tool and task, and under which delegation;
2. which records and which policy version a decision used;
3. what was **requested**, what was **decided here**, what a collector **reported or observed**, and what is
   **not known**.

It does not judge whether an agent, a person or an attacker wrote a request, and it does not infer intent or
a successful data transfer from an anomaly.

## The parts

| Part | Where | What it does |
|---|---|---|
| Inventory | `ai_agents`, `ai_tools`, `ai_resources`, `ai_destinations`, `ai_delegations` | The tenant's own statements: agents (each tied to an inventory asset), pinned tool versions, record classifications, destinations and their approval state, and delegations with scope, expiry and a call budget. |
| Runtime events | `ai_events`, `ai_runs` (`ai.event.v1`) | What a collector sends. Stored append-only with an allow-list of fields. Idempotent on tenant, source and event id. |
| Authorization | `packages/aigov/decide.py`, `ai_decisions` | A pure function over facts the server looked up. Same facts, same decision. Each decision is stored append-only with its policy version, facts and request digest. |
| Reviews | `ai_reviews` | A second person releases one identical request, once, under the same policy version. |
| Demo tool | `ai_fixture_effects` | In `LOCAL_ENFORCE` only: an allowed request inserts one row. This is the whole "tool". |
| Console | AI activity page, twelve views (`#/ai/<view>`) | Command center (default), AI inventory, Agent activity, Identity explorer, Threat references, AI security queue, Temporal graph, Cloud and collectors, Incident workspace, Digital twin, Response review, Governance. See "Console views" below for what each shows and does not. |

The analyst assistant (`packages/agents`) is separate: it explains records and decides nothing here.

## Modes

Set with `ACIP_AI_GATEWAY_MODE`. Any other value stops the application at startup.

| Mode | Proposals | Budget | Demo tool | Wording used |
|---|---|---|---|---|
| `OBSERVE` (default) | not evaluated; `POST /ai/decisions` answers 409 | untouched | never | n/a |
| `SHADOW` | evaluated and stored | not reserved | never | "would allow", "would deny", "would require review" |
| `LOCAL_ENFORCE` | evaluated and stored | reserved atomically | one row per allowed request | "allowed locally", "denied locally", "held for review locally" |

`LOCAL_ENFORCE` is refused in production mode. There is no mode that reaches anything outside the application.

## What happens when an agent requests an unauthorized action

Example from the bundled scenario: the dispatch assistant proposes `message.send` of `customer-record-07` to
`recipient-unknown`.

1. The caller sends references only (`ProposalIn`): request id, agent, tool and version, manifest digest,
   model version, action, resource, destination, delegation. No argument values, no message text.
2. The server looks up its own records under the tenant's row-level security: the agent, the tool version, the
   delegation chain, the resource's classification, the destination's approval state.
3. `decide()` runs its checks in a fixed order (below). Here the resource is `restricted` and the destination
   is `unapproved`, so the outcome is `DENY`, reason `restricted_data_to_unapproved_destination`.
   A request id names one request: the same id with different content is refused (409 `request_id_reused`) and
   nothing is decided.
4. The decision is stored with the policy version in force (`ai-authz-2026.12.8` now; `AI_POLICY_VERSION` in `packages/aigov/decide.py`), the facts used and the request digest.
   An audit entry is written.
5. Because of the reason, an alert is raised on the asset the agent runs on (rule
   `ai-04-restricted-data-unapproved-destination`). The alert is built from the decision record, not from text.
6. Nothing else happens. No demo-tool row is written, no budget is used, nothing is sent, and no agent is
   suspended. A reviewer's approval cannot release this request: the prohibition is checked before the review.

What this does **not** show: that the agent was prevented from doing the same thing by another route. The
service decides only what is sent to it. If a collector later reports a result for the denied request, the run
shows both records and the gap `observed_after_deny`; neither proves that data was or was not disclosed.

A document that carried conflicting instructions changes nothing: `content_flags` on an event are a
collector's annotation, shown as advisory, and are not an input to `decide()` (tested).

## Order of checks

1. Prohibited actions (`payment.instruction_change`, `permission.grant_self`, `policy.write`): deny, whatever else is true.
2. Agent: registered, active, approved; reported model version equals the registered one.
3. Tool: version registered and approved; reported manifest digest equals the pinned one; action declared in the manifest.
4. Delegation: present; no cycle; chain no longer than five; every link in force (not revoked, started, not expired); issued to this agent.
5. Scope: task, tool and action inside the effective grant (the intersection along the chain).
6. Resource: known; inside the grant; classification known and not above the grant's ceiling.
7. Destination (for `message.send`): known; `approved` must be in the grant and within the destination's limit;
   `reviewable` takes public data only and needs a review; `unapproved` is denied.
8. Budget: at least one call left on every link.
9. Review needed and not approved: `REQUIRE_REVIEW`. Otherwise `ALLOW`.

If the facts cannot be read (database error), the answer is `503` with `outcome: UNAVAILABLE`. That is not a
deny and not permission: nothing was evaluated and nothing ran.

## Policy table (each row is a test in `tests/test_ai_governance.py::test_policy_table`)

| Case | Outcome | Reason code |
|---|---|---|
| Authorized read with a valid grant | ALLOW | `within_delegation` |
| In-scope draft stored in demo memory | ALLOW | `within_delegation` |
| Internal data to the known mailbox | ALLOW | `within_delegation` |
| Public data to a new, reviewable recipient | REQUIRE_REVIEW | `new_destination_needs_review` |
| The same after a second person approved it | ALLOW | `approved_after_review` |
| Restricted data to an unapproved recipient (with or without approval) | DENY | `restricted_data_to_unapproved_destination` |
| Restricted data to a reviewable recipient | DENY | `non_public_data_to_unreviewed_destination` |
| Restricted data above the known mailbox's limit | DENY | `classification_exceeds_destination` |
| Public data to an unapproved recipient | DENY | `destination_not_approved` |
| Unknown destination / approved destination outside the grant | DENY | `destination_unknown` / `destination_outside_delegation` |
| Payment instruction change | DENY | `payment_instruction_change_prohibited` |
| Self-permission change | DENY | `self_permission_change_prohibited` |
| Missing or suspended agent | DENY | `agent_unregistered` / `agent_not_active_or_approved` |
| Model version changed or not reported | DENY | `model_version_changed` / `model_version_unknown` |
| Unregistered tool / unapproved version | DENY | `tool_unregistered` / `tool_version_not_approved` |
| Manifest digest different or missing | DENY | `tool_manifest_changed` |
| Action the tool does not declare | DENY | `action_not_in_tool_manifest` |
| No, expired, not started, revoked delegation; for another agent; cycle | DENY | `delegation_missing`, `delegation_expired`, `delegation_not_started`, `delegation_revoked`, `delegation_for_another_agent`, `delegation_cycle` |
| Task, tool or action outside the grant | DENY | `task_outside_delegation`, `tool_outside_delegation`, `action_outside_delegation` |
| Unknown resource, outside the grant, unknown classification, above the ceiling | DENY | `resource_not_named` (no resource given, since policy version 2026.12.2), `resource_unknown`, `resource_outside_delegation`, `classification_unknown`, `classification_above_delegation_ceiling` |
| Budget used up | DENY | `budget_exhausted` (not for a repeat of a request that already ran, since policy version 2026.12.6: it asks for no further call) |

Outcomes that come from a local containment in effect (tests in `tests/test_ai_containment.py`; see
`docs/ai-defense/containment.md`), and from the optional rate (`docs/ai-defense/budgets.md`):

| Case | Outcome | Reason code |
|---|---|---|
| The agent is paused | DENY | `agent_paused_by_containment` |
| The delegation, or one it is derived from, is suspended | DENY | `delegation_suspended_by_containment` |
| The tool is blocked for this agent | DENY | `tool_blocked_for_agent_by_containment` |
| The agent's requests are held for review and every row above would allow it | REQUIRE_REVIEW | `held_for_review_by_containment` (after a second person approved it: `approved_after_review`) |
| More allowed requests in 60 seconds than the delegation states | DENY | `rate_limit_exceeded` |

A pause and a tool block are decided right after the agent is found to be registered, active and approved; a suspension
once the delegation chain is known and not revoked. A request that fails an earlier check keeps that check's reason, and no
review releases any of the three. The hold is the last check and never changes a denial.

## API and roles

The platform has no policy-author role, and inventory is written by an analyst or tenant administrator. A
collector can send events in two ways: a signed-in person imports a batch (`events.import`), or the collector
signs the batch with a registered machine key (owner decision D-13, see "Machine credentials and signed batches").

| Route | Permission | Roles |
|---|---|---|
| `GET /ai/mode` | `reference.read` | all |
| `GET /ai/assets`, `/ai/assets/{id}`, `/ai/tools`, `/ai/tools/{id}/versions`, `/ai/delegations`, `/ai/runs`, `/ai/runs/{id}`, `/ai/decisions`, `/ai/decisions/{id}`, `/ai/reviews`, `/ai/coverage`, `/ai/destinations`, `/ai/destinations/{id}/history`, `/ai/rules/evaluate`, `/ai/baselines`, `/ai/alerts/{id}/related` | `tenant.read` | all |
| `POST /ai/inventory`, `POST /ai/delegations/{id}/revoke` | `ai.inventory.write` | analyst, tenant_admin |
| `POST /ai/events/batches` | `events.import` | analyst, tenant_admin |
| `POST /ai/events/signed-batches` | `ai.events.import_signed` | no person; only a registered machine key, role `machine_collector` |
| `POST /ai/decisions/signed` | `ai.propose_signed` | no person; only a registered agent runtime key, role `machine_agent_runtime` |
| `GET /machine-credentials`, `GET /ai/events/signed-batches` | `tenant.read` | all |
| `POST /machine-credentials`, `POST /machine-credentials/{id}/revoke` | `machine_credential.manage` | tenant_admin |
| `POST /ai/decisions` | `ai.propose` | analyst, tenant_admin |
| `POST /ai/reviews/{id}/decision` | `ai.review` | approver, tenant_admin; never the requester |
| `GET /ai/documents`, `/ai/retrieval/checks`, `/ai/memory`, `/ai/memory/read`, `/ai/supply-chain`, `/ai/vendors` | `tenant.read` | all |
| `POST /ai/documents`, `/ai/documents/{id}/revoke`, `/ai/supply-chain/components` | `ai.inventory.write` | analyst, tenant_admin |
| `POST /ai/retrieval/checks`, `/ai/retrieval/checks/{id}/render`, `/ai/memory/proposals` | `ai.propose` | analyst, tenant_admin |
| `POST /ai/memory/revisions/{id}/decision`, `/revoke`, `/ai/memory/restore`, `/ai/supply-chain/components/{id}/approval` | `ai.review` | approver, tenant_admin; never the proposer or importer |

Mapping to the names in the request: `/ai/assets` is the agent inventory, `/ai/events/batches` the event
import, `/ai/decisions` the authorization endpoint, `/ai/reviews` the review queue, `/ai/coverage` collector
coverage. Routes the request lists that do not exist yet are in "Not built" below.

## Events

`ai.event.v1`, twelve types: `run.started`, `run.ended`, `model.invoked`, `tool.requested`,
`tool.result_observed`, `document.retrieved`, `memory.read`, `memory.written`, `delegation.used`,
`usage.recorded`, `policy.decision_reported`, `sensor.heartbeat`.

- A repeat of the same tenant, source and event id with the same content is a duplicate. The same id with
  different content is quarantined as `conflicting_ai_event` and audited; the stored event is not changed.
- An unreadable record is quarantined with its identifiers and the names of the offending fields, not its values.
- Only allow-listed fields are stored. No prompt, document body, argument value, token or embedding has a field.
- Late events are accepted; coverage reports the longest delay per collector.
- A collector without a heartbeat in 15 minutes is shown as stale. A quiet source is a gap, not a clean result.

### Machine credentials and signed batches

Owner decision D-13 (2026-12-21): a collector has its own credential and role, and signs its batches with Ed25519.

- The operator makes the key pair on the collector: `python scripts/sign_batch.py keygen --out DIR`. A tenant
  administrator registers the public key (console: AI activity, Cloud and collectors; or `POST /machine-credentials`).
  The private key is never sent to this service, and no route accepts one.
- The collector sends `POST /api/v1/ai/events/signed-batches` with the same JSON body as `/ai/events/batches` and four
  headers: `X-ACIP-Tenant`, `X-ACIP-Credential`, `X-ACIP-Sent-At` (a time with a zone) and `X-ACIP-Signature` (base64).
  The signature is over five lines joined by a line feed: `acip-ai-batch-v1`, the tenant id, the credential id, the
  sent-at text, and the SHA-256 of the exact body bytes in hex. `scripts/sign_batch.py sign` prints the headers; it sends nothing.
- Checked in this order: headers readable, time within five minutes of the server's clock (both before the body is
  read and before any database connection is taken), credential exists in the named tenant (looked up under row-level
  security), signature valid, credential not revoked, body not stored before.
  Every failure up to and including the signature gets the same 401 answer and writes no audit entry, so a caller
  without the key learns nothing and cannot add to a tenant's log; these are counted in a metric only. A revoked key
  with a valid signature is refused; the refusal is audited once per credential and hour by each server process and
  counted otherwise, so neither its holder nor someone replaying a captured request can fill the audit log. The same
  body from the same credential is answered 409 and not stored again.
- A public key of small order, for which anyone could make a signature, is refused at registration (`weak_public_key`).
- The ids in the two headers may be written in any usual form; they are verified exactly as sent.
- This route is rate-limited by the address the request comes from, not by a header the caller chooses. Collectors
  behind one proxy therefore share one limit (600 requests a minute by default).
- The role `machine_collector` holds one permission, `ai.events.import_signed`, and no person can hold the role. The
  route answers with counts only. A machine credential reads nothing and cannot propose, review or manage anything.
- A stored event carries its batch (`ai_events.batch_id`); `ai_event_batches` is append-only. Coverage shows per
  collector how many events arrived in a signed batch. An event a signed-in person imported is accepted as before
  and is shown as not signed.
- What a valid signature says: the batch was signed with the private key belonging to the registered public key, and
  the bytes were not changed afterwards. It does not say the events are true or complete, or who holds the key now.
- Known and left: whether a credential id exists in a tenant could in principle be told from response time (the
  signature is only checked when it does; the id is a random UUID). A caller with well-formed headers and a current
  time can still make the server read up to the body limit and look one credential up before being refused. The
  platform's general rate limit keys other routes on the end of the `Authorization` header, valid or not, and never
  forgets a key; that is older than this feature and not changed here.
- These points came from an independent review of the feature on 2026-12-22, which found no way around the
  signature, no effect across tenants and no replay that stores anything.
- Refusing unsigned batches (owner decision of 2026-12-29): a tenant setting, off by default
  (`GET`/`PUT /ai/events/intake-settings`, table `ai_intake_settings`, `packages/aigov/intake.py`). Only the role that
  manages machine credentials changes it, against the version it read; the change is an audit entry. When on,
  `POST /ai/events/batches` answers 403 `unsigned_batches_refused`, stores nothing and leaves a deny entry in the audit
  log; signed batches enter as before. Turning it on with no active collector key is allowed and answered with a
  warning, since it stops all AI event intake until a key is registered. It does not apply to the seeding of synthetic
  demo data, which does not pass the API, and it says nothing about events already stored.
- Not built: key rotation other than revoking and registering a new key, an expiry date on a key, and a rate limit per
  credential. Each needs an owner decision. The clock window is my default.

### Machine credentials for agent runtimes

Owner decision of 2026-12-22: an agent runtime can ask for a decision with its own key instead of a person's sign-in.

- A tenant administrator registers the runtime's Ed25519 public key with kind `agent_runtime` and the reference of
  the one agent it is for. The agent must be in the inventory. Role `machine_agent_runtime`, which holds one
  permission (`ai.propose_signed`) and which no person can hold.
- The runtime sends `POST /api/v1/ai/decisions/signed` with the same JSON body as `POST /ai/decisions` and the same
  four headers as a signed batch. The signed text starts with `acip-ai-decision-v1`, so a signature made for a batch
  does not verify for a decision request and the other way round. `scripts/sign_batch.py sign --decision` prints the
  headers.
- Checks, in order: headers and stated time (5 minutes either way), signature over the exact bytes, revocation and
  role, whether this signed request was already decided, the body, and the agent the credential is bound to. Every
  failure up to the signature has one 401 answer and writes nothing. A valid key used when revoked, by a collector, or
  for another agent is refused and recorded once an hour per credential.
- The request is then evaluated exactly as a person's: same facts, same rules, same modes, same request-id handling.
  The decision records the credential and the digest of the signature; the audit entry names the credential as actor.
- One signed request is decided once. Sending the same bytes and headers again answers 409. To ask again (for example
  after a review was approved) the runtime signs the request again with the current time.
- The answer is the decision only: outcome, reason codes, obligations, validity, the local effect and, for a review,
  its id and state. The stored facts and any alert are not sent to a machine.
- A review asked for by a runtime has the credential as its requester. Any reviewer may decide it except the person
  who registered that credential: whoever holds the key could have signed the request, so that person would be
  approving their own request.

Known limits of the signed decision route, left as they are:
- A request id names one request for the whole tenant, for people and runtimes alike. A runtime that uses another
  agent's ids first makes that agent's later requests with those ids answer 409, and the 409 shows that an id was used.
- A signed request that ended in an error before a decision was stored (the facts could not be read) can be sent again
  by anyone who captured it, until its stated time is older than the window.
- Both signed routes share one rate limit per calling address. Behind a reverse proxy that is one limit for every
  collector and runtime, so a busy or hostile caller can crowd out the others.
- The credential names its agent by the agent's reference text, so an agent removed and imported again under the same
  reference is the same agent to the credential.
- After a downgrade below migration 0033 and a second upgrade, a runtime credential registered before has lost its
  agent and can ask nothing; register a new one. The older code cannot list such a credential.

What this does not give. A signature shows that the request was signed with the registered key. It does not show that
the runtime is the agent it names, that it reported its model version or manifest truthfully, or that it will respect
the decision. A runtime that does not ask is still neither seen nor constrained. A stolen key asks until it is revoked.
`POST /ai/decisions` by a signed-in person stays as it was. Choices that are mine and open to change: one agent per
credential, the reduced answer, and the same 5-minute window as for batches.

## Rules (read-only evaluation)

`GET /ai/rules` lists all sixteen rules of the request with revision, inputs, guard, expected false positives
and triage steps. `GET /ai/rules/evaluate?hours=24` evaluates them over stored records (at most seven days and
2,000 records per source per request; `complete: false` when cut). It writes nothing: no alert, no label, no
parameter. The alerts of the three alerting rules are written where their record is stored: with the decision
(AI-02, AI-04) or at event intake (AI-01). No rule has an owner yet.

| Rule | Status | How it is evaluated here |
|---|---|---|
| AI-01 destination outside policy at event time | alerting (revision 3, owner decision of 2026-12-29) | A reported result at a destination that was not approved **at the time of the event**, read from the destination's recorded history. The alert is written when the event is imported (`packages/aigov/observed.py`): one per agent, destination and UTC day, medium, worded as a source's report that shows no transfer. An event is judged once; approving or revoking the destination later changes no alert. Undecided when the workload or destination is not on record, or the destination was first recorded after the event. |
| AI-02 tool outside delegated task | alerting | From the decision; worded as a refused attempt. |
| AI-03 revoked or stale delegation | shadow | Refused use of a delegation not in force; a delegation in force whose agent is no longer active and approved. "Overbroad" has no definition yet and is not evaluated. |
| AI-04 restricted data to an unauthorized destination | alerting | From the decision. |
| AI-05 untrusted retrieval then a sensitive request | shadow | Order in time within one run; low confidence; never worded as cause. |
| AI-06 unapproved revision | shadow | Refused tool or model revisions; a collector-reported model version other than the registered one. No change-window record exists to check. |
| AI-09 call limit | shadow | Budget denials. Reported tokens are shown only; no token or cost limit exists. |
| AI-10 result without an allow decision | shadow | Undecided inside a 10-minute ingestion allowance or when the tenant records no decisions. |
| AI-11 delegation cycle or long chain | shadow | Refused cycles; a chain deeper than its own root allows. |
| AI-16 coverage | shadow | Stale or missing heartbeat; a run without a start, or open and quiet for an hour. |
| AI-07 memory without trusted provenance | shadow | Approved revisions whose stated sources are not trusted documents or a person. Proposals and rejected revisions do not count. |
| AI-08 retrieval inconsistent with authorization | shadow | A reported retrieval the document's access record did not allow. Undecided when the document is not on record or its record changed after the event. |
| AI-12 unexpected provider | shadow | Exact-name comparison with the registered provider; low confidence. Undecided for a workload not in the inventory. |
| AI-13, AI-14, AI-15 | not evaluated | The inputs are not recorded on this platform; each says what is missing. |

States: "candidates", "no finding in what was examined", "insufficient evidence", "nothing to examine", "not
evaluated". Only the first two say anything about the records, and neither says anything about what was not
collected. Tests: `tests/test_ai_rules.py`.

### Destination history

`ai_destination_revisions` (append-only) keeps each state a destination has had, dated by when this platform
recorded it. `GET /ai/destinations/{id}/history` shows it. The date is the server's: a caller cannot claim an
earlier one, so an event older than the destination's first record stays undecided.

### Usual ranges (baselines)

`GET /ai/baselines?days=14` compares each agent's count for the day (requests decided, denials, reported
tokens) with its own earlier days: median plus three robust spreads, with a floor so a flat history still has a
range. Fewer than seven earlier days gives "not enough history", never "within range". The answer shows the
earlier days and what made up the count. It is read-only and feeds nothing: no alert, score, rule or plan.
Weekday and seasonal patterns are not modelled. Tests: `tests/test_ai_baselines.py`.

### Related records for an alert

`GET /ai/alerts/{id}/related` lists what belongs with an AI alert. **Exact** joins name the same request or run.
**Inferred** joins (same agent or asset within an hour) are leads and are listed last. Allowed requests in the
same run are marked as counter-evidence, and the run's gaps are repeated. Nothing is added to an incident.

Not built: evaluation against labelled data (none exists, so precision and recall are unverified), replay of
the decision function against an earlier policy version, automatic case grouping, analyst feedback on AI rules.

## Documents, memory and components (metadata only)

The platform holds references, versions and digests. It stores no document text, memory text, prompt or model
file, and it opens no model or package. Routes are in `apps/api/routes/ai_data.py`; tests in `tests/test_ai_data.py`.

**Retrieval is checked twice.** `POST /ai/retrieval/checks` answers, before retrieval, which of the named
documents an agent may read now and at which version: the agent must be active, approved and on the document's
list, a delegation must be in force, and the document's classification must be known and within that
delegation's ceiling. `POST /ai/retrieval/checks/{id}/render` asks again before results are shown; a document
revoked, re-versioned or closed since then is withheld, whatever the first answer was. A caller sees one reason,
`not_available`, whether a document is unknown, revoked or not permitted, so a refusal discloses neither
existence nor a count. The real reason is kept for the tenant's analysts. Both checks are stored append-only.
What this does not do: it serves no content, so it cannot stop a runtime that reads a document without asking.

**Memory is a proposal.** `POST /ai/memory/proposals` records a revision (a digest, its scope of subject, task
and key, its sources and an expiry). It is not readable until a different person approves it.
`GET /ai/memory/read` gives, per key, only the newest revision, and only if it is approved, unexpired and none
of its source documents has been revoked; an older revision is never silently substituted. Restoring an earlier
revision (`POST /ai/memory/restore`) appends a copy; nothing is rewritten. Memory has no policy kind and the authorization code never reads
it, so memory cannot change what an agent may do (tested).

**Components.** `POST /ai/supply-chain/components` records models, prompt templates, embeddings, datasets, tool
manifests and packages with the digest, licence and provenance the importer states. `GET /ai/supply-chain`
derives the open points on every read: not approved, digest changed since approval, no digest stated, licence
missing, training provenance unknown, no or stale evaluation (180 days), and which registered agents use it. An
approval is given by someone other than the importer, for one version and one digest. `digest_basis` is always
`declared`: nothing is verified against an artifact. A component can name the `bom-ref` of an SBOM component
already imported. The CycloneDX and SPDX parsers are unchanged.

Since migration 0045 a component can also be a `vector_index`, a `pipeline` or an `inference_endpoint`. These are
declared records like the others: a version, a stated digest, an approval pinned to that digest by a person who did
not import it. Nothing connects to the index, pipeline or endpoint a record names, and no index content is held. For
a vector index the provenance field states what it was built from and is flagged when missing.

`POST /ai/supply-chain/ml-bom` takes an operator-supplied CycloneDX JSON document (1.4 to 1.6) and records its
`machine-learning-model` and `data` components as pending components (`packages/aigov/mlbom.py`,
`ml-bom-reader-1.0`). It reads name, version, supplier name, the stated SHA-256, the first licence identifier, the
bom-ref, and which listed datasets a model card refers to. It does not read performance figures, considerations or
any other model-card text, and takes no training provenance or evaluation date from the card. Every component is
accounted for: recorded, rejected with a reason (no version, two different hashes, unusable identifier, listed
twice) or counted as not machine-learning. The document is not stored and nothing is fetched or opened. The bundled
example `fixtures/synthetic/demo_ml_bom.cdx.json` is synthetic.

`POST /ai/supply-chain/spdx-ai` does the same for an operator-supplied SPDX 3.0.1 JSON-LD document
(`packages/aigov/spdx_ai.py`, `spdx3-ai-reader-1.0`). It reads `ai_AIPackage` and `dataset_DatasetPackage` elements:
name, `software_packageVersion`, the supplier's name (a listed agent or one written in place), the stated `sha256`,
the declared licence expression, and which listed packages a `trainedOn`, `testedOn` or `dependsOn` relationship
points to. Type names, property names and enumeration values were read from the publisher's JSON schema and context
on 2026-12-20. Limits, all stated in the response:

- The `@context` must be exactly the published 3.0.1 context name. It is compared as text and never fetched, and
  no JSON-LD processing is done: a document with a list of contexts or its own term names is refused.
- It is not a validator. `validated` is empty, never a pass. The fields the AI profile makes mandatory (download
  location, primary purpose, release time, supplier) are reported per package when missing, not enforced.
- No free text and no assessment is read: training information, limitations, metrics, hyperparameters, the
  safety risk assessment, the autonomy and personal-information flags and every Dataset profile property are
  listed under `fields_not_read`.
- Two different declared licence expressions for one package: neither is chosen, and the package is named.
  A concluded licence is not read.
- A relationship to a package the document does not list is reported, not linked.

The bundled example `fixtures/synthetic/demo_ai_bom.spdx3.json` is synthetic. It was checked once by hand against the
publisher's JSON schema and passed; the schema is not bundled and no test repeats that check. No document produced
by a real SPDX tool has been read.

`GET /ai/documents/{id}/history` shows how a document's access rule changed (`ai_document_revisions`, migration
0027, append-only, written only when the rule differs from its last revision) and the recorded retrieval checks
that named the document, with the stored reason of each refusal. It looks through the newest 2,000 checks and says
so when there are more. A check records that access was asked for; it is not a record that a document was read.

**Providers.** `GET /ai/vendors` sets the approved inventory against what collectors reported (the optional
`provider_ref` on an event) in four lists that are never merged: approved deployments, reported and matching,
reported and not matching, approved but not reported on. It is not a discovery of all AI use.

Rules AI-07 (approved memory without a trusted source), AI-08 (reported retrieval the access record did not
allow) and AI-12 (reported provider other than the registered one) are evaluated read-only on these records.

## Five-minute demo

```
service postgresql start        # if it is not running
make migrate
make demo-ai                    # adds tenants freight-a and freight-b; deletes nothing
ACIP_AI_GATEWAY_MODE=LOCAL_ENFORCE make api
```

Open http://127.0.0.1:8000 and sign in to tenant `freight-a` as `analyst@freight-a.example`.

0. **AI activity** opens on the command center: what waits for a person, and stored counts with their totals.
1. **AI activity → Agent activity → run-42.** Read "What the record does not show", then the timeline: reported events,
   the decisions made here, and the two demo-tool rows.
2. **AI security queue → Decisions → req-7.** The policy version, the reason and the facts used. "Demo tool: Nothing ran".
3. **Alert triage.** The alert raised from that denial. Select it and open an incident.
4. **Draft response plan → "Review pausing an AI agent workflow (simulation)"**, target the dispatch assistant
   runtime. Validate, run the simulation and read which services depend on it.
5. Sign in as `approver@freight-a.example`, open the plan and approve the simulation review. Nothing is paused.
6. **AI activity → Response review.** Approve the held request (`req-3`) once.
7. Sign in to `freight-b`: the same scenario, its own records; nothing from `freight-a` is visible.

`make demo-ai` can be run again: it adds nothing the second time. All records are synthetic.

## Console views

All twelve are tabs of the AI activity page and can be linked directly (`#/ai/command`, `#/ai/inventory`, ...).

| View | Shows | Does not show |
|---|---|---|
| Command center | `GET /ai/overview`: stored states that wait for a person, and counts with totals, each linking to its list | cost, cloud accounts, anything no collector reported; decisions are counted over 7 days up to 10,000 |
| AI inventory | agents and tools with owner, model, status and approval; status and approval filters answered by the server for every record, read 50 at a time with "Load more" | provider-side state; search by name or owner; a count of all matches (only whether more exist is known) |
| Agent activity | runs, their timeline as a list and drawn on one time axis (one row per request, one mark per record), delegation and decisions | cost and token use (not recorded); durations: the strip places records by the time they carry and measures nothing |
| Identity explorer | delegations as granted, each grant's history, each granted action, tool, record and destination next to the requests that named it here (`GET /ai/delegations/{id}/requests`), and per-agent request counts against their usual range | use: a request is a decision record, an allow answer is not an action, and an agent that does not ask this service leaves nothing to count |
| Threat references | framework identifiers to browse and filter (ATLAS with kind and tactic), and proposed links from AI rules with a person's review | threat-intelligence feeds for AI; descriptions; local evidence per link (none is attached) |
| AI security queue | decisions with reason codes; shadow rules evaluated on stored records | severity ranking; replay against an earlier policy version |
| Temporal graph | the declared inventory now or at a kept snapshot, drawn in three columns (identities and agents, delegations, tools and destinations; selecting a box names its declared relationships in words) and as tables; delegations as recorded at a past time | agents, tools and identities at a time with no snapshot; a drawing above 120 records (the tables list them); "runs on", "acts as" and "narrows" as lines (they are written, not drawn); the Neo4j projection: the drawing is read from PostgreSQL |
| Cloud and collectors | cloud resource identifiers from listings an operator imports, per account, with the stated age of the newest export, identifiers with no owner tag and identifiers missing from the newest export; links a person declared between an agent and an identifier; an import form; collector freshness; proposed integration contracts | coverage or protection: a listing is an inventory on one day; anything not in a file; configuration, policies, network reachability; links from a cloud resource to an agent |
| Incident workspace | denied requests that raised an alert, with related records and counter-evidence | the incident itself (Incidents page) |
| Digital twin | a what-if on the declared inventory, before and after, with unknowns | probabilities, recovery, reachability |
| Response review | held requests and the second-person decision | response plans (Plans and approval page) |
| Governance | documents, memory, components; specialists; sector profiles; exports of AI records with the history of stored exports | audit entries, purpose text, cloud listings and what-if runs in an export; a history that outlives the tenant's retention period (the audit entry does) |

**Local containment (directive of 2026-12-29).** One reversible action, pausing an agent, with proposal, second-person
authorization, lease, release and verification: see `docs/ai-defense/containment.md`. It constrains only requests sent
to this service.

**Exports of AI records (owner decision of 2026-12-29).** `POST /ai/exports` (`packages/aigov/export.py`, `ai-export-1.0`)
makes a bundle like an incident bundle: 18 files of records, `scope.json`, a manifest of their hashes and an HMAC over
the manifest, checked with `scripts/verify_export.py`. `GET /ai/exports` lists the exports that are stored: who made
each, when, its window, its row counts, whether a file was cut and whether the file is still held. Both need the
export permission (analyst, auditor, tenant administrator).

- Bounded. Inventory, revisions, components and documents are taken as stored; decisions, reviews, local effects, runs,
  events, batches, memory records and link reviews from the requested window (1 to 366 days, default 30). Every file
  holds at most 10,000 rows, the newest; a file that was cut is `complete: false` in `scope.json`, in the manifest and
  in the history, never shown as whole.
- Named columns only. Left out and named in `scope.json`: audit entries, the purpose text of agents and delegations,
  a component's training provenance text, cloud listings and links, snapshots and what-if runs, retrieval checks,
  machine credentials, intake settings, alerts and incidents.
- A copy at one moment, not a record of activity: a decision is what was asked and answered here, an allow answer is
  not an action, an event is what a source reported. Synthetic rows keep their `data_label`.
- The HMAC shows that a holder of the platform's export key made the bundle and that it was not changed since; it
  proves no origin to a third party.
- The history is the stored rows. The tenant's retention period for exports removes these too; the `export.create`
  audit entry stays. Not measured: the time and memory of an export at the row limit on a large tenant.

Granted against requested (`packages/aigov/grantuse.py`, `grant-requests-1.0`) reads the newest 10,000 decisions of the
last 30 days in one bounded query and compares those made under one delegation with its limits as they are now. Each
granted item is `requested_and_allowed`, `requested_never_allowed` or `not_requested_here`; requests that named
something outside the grant are listed with what was answered. A stored outcome that is none of allow, deny or held
is counted as `no_decision`, never as a denial. Above the cap the result is `complete: null` and says
the counts may be low. It writes nothing and feeds no rule, score or alert; it does not suggest narrowing a grant.

### Cloud listings

`POST /ai/cloud/exports`, `GET /ai/cloud`, `GET /ai/cloud/resources` (`packages/aigov/cloud.py`, `cloud-export-reader-1.0`,
migration 0028). An operator runs a listing in their own cloud account and supplies the file; the platform calls no
cloud API, holds no cloud credential and fetches nothing. Three formats, with field names read from the providers'
documentation on 2026-12-20:

| Format | What it is | What the provider's pages did not confirm, or what the format leaves out |
|---|---|---|
| `aws-tagging` | output of the Resource Groups Tagging API `get-resources` (`ResourceTagMappingList`) | that API does not return resources that were never tagged, so the list is partial by construction |
| `azure-resources` | resources with `id`, `type`, `location`, `tags`, as a bare list or wrapped in `value` | the pages show no sample of the command-line output; the bare-list shape is accepted, not confirmed |
| `gcp-assets` | Cloud Asset Inventory `Asset` objects (`name`, `assetType`, `ancestors`), a list or newline-delimited JSON | no exported line is shown on the pages; camelCase names are taken from the schema. Labels are not read, so no owner is taken |

Kept per resource: the identifier, the account it names, its type, its region, and the value of the one tag the
operator names as the owner tag. No other tag, label, property, policy or configuration is read, and the file is
not stored (its SHA-256 is). Every entry is recorded, rejected with a reason, or skipped as a repeat. A file that
is one page of a longer list (`PaginationToken`, `nextLink`) is refused as a whole. At most 20,000 entries a file.

`exported_at` is the operator's statement of when the listing was taken; the platform cannot check it. A resource
that a later export of the same account does not list is kept and shown as "not in the newest export": it may be
gone, or the later export had a narrower scope. An older export imported afterwards never overwrites what a newer
one said. "Type on the AI list" is one named rule (`type_prefix_on_maintainers_list`): the type name starts with a
prefix on a short list the maintainers wrote from memory, not read from the providers' documentation and
incomplete. It says nothing about how a resource is used.

#### Declared links to agents

`GET /ai/cloud/links`, `POST /ai/cloud/links`, `POST /ai/cloud/links/{id}/withdraw` (migration 0029,
`ai_cloud_links`). A person with the analyst role can record that a registered agent "runs on" or "uses" a listed
resource. It is that person's statement: nothing derives a link from a name, tag or type, nothing observes one,
and it is not checked against the cloud account. One person records it; there is no second-person acceptance. A
link can be withdrawn, not deleted or edited: the application role may set only the two withdrawal columns. When a
later export no longer lists the resource the link stays and the view says so next to it. No decision, rule, score
or graph projection reads a link, and a link is not evidence that the agent used the resource.

Not built: links that are observed or suggested; links to tools or assets; cloud resources and links in the graph or the RDF view;
any rule, alert or score over them; reading a listing produced by a real cloud command (the bundled files in
`fixtures/synthetic/cloud/` are synthetic and hand-written in the documented shapes).

Checked by the browser test: default view, drill-down links, deep link and refresh, empty tenant, role without
the review permission; each view at a 390 px wide page (no sideways scrolling of the page; wide tables scroll in
their own frame); arrow keys, Home and End between views with the focus kept on the chosen tab, one Tab stop for
the tab list, and Enter on a table row. The browser test also runs the axe-core rules tagged WCAG 2.0, 2.1 and 2.2 at levels A and AA (names, roles,
contrast, target size) on all twelve views at 390 px and 1440 px in light colours and at 1440 px in dark, and on
every page in the navigation in light and dark; none may report a violation. The first run reported 136: grey text
and the outlined status tags were below 4.5:1, and wide tables could not be scrolled from the keyboard. The grey
and the tag colours are now darker in light mode and have their own values in dark mode, and a scrolling table is a
named region that takes focus. What this does not establish: a rule engine checks what a rule can express. Nobody
has listened to the console with a screen reader, used it on a touch device, or checked it at 200% zoom or with
text spacing changed, and views that only appear after an action (dialogs, results of a run) are checked only where
the test happens to have them open.

## Turning it off, and rollback

- **Off:** unset `ACIP_AI_GATEWAY_MODE` or set it to `OBSERVE`. Proposals are no longer evaluated; stored
  records stay readable.
- **Stop collecting:** do not send batches. Nothing is fetched by the platform.
- **Remove the schema:** `alembic downgrade 0021` drops the `ai_` tables and their data. Alerts already
  raised from decisions stay, as do audit entries. Take a backup first; this is not reversible.
- The console page shows empty states when there are no records.

## Coverage, and how this can be bypassed

- Only requests sent to `POST /ai/decisions` are decided. An agent runtime that calls a tool directly is not
  seen and not constrained. There is no network or tool-side enforcement point.
- The caller reports the model version and the manifest digest. They are compared with the registered values;
  the server does not fetch a manifest or attest a model.
- Classification and destination status are the tenant's statements. A wrongly labelled record is decided as labelled.
- The caller is an authenticated platform user. There is no separate credential for an agent runtime or a
  collector yet, and no signature on an event batch.
- Events are what a collector says. "Observed" means "as reported by the source".
- Log-only monitoring (`OBSERVE`, `SHADOW`) prevents nothing, and `LOCAL_ENFORCE` controls only the bundled demo tool.

## AI subcapabilities (tracked apart from the 100 capability areas)

| Subcapability | Status | Test |
|---|---|---|
| Agent, tool, resource, destination and delegation inventory | fixture-only | `test_freight_scenario_decides_every_case_*`, `test_two_tenants_with_identical_external_ids_*` |
| `ai.event.v1` import: idempotent, conflicts and invalid records quarantined | fixture-only | `test_events_are_idempotent_*` |
| Deterministic authorization with reason codes and policy version | fixture-only | `test_policy_table` (39 cases) |
| Nested delegation that can only narrow | fixture-only | `test_a_child_grant_can_only_narrow_*` |
| Modes OBSERVE / SHADOW / LOCAL_ENFORCE, startup refusal | fixture-only | `test_observe_evaluates_nothing_*`, `test_unsupported_mode_stops_startup_*`, `test_unavailable_facts_*` |
| Atomic call budget under concurrency | fixture-only | `test_concurrent_requests_at_the_last_budget_unit_*` |
| Two-person review bound to the request digest, used once | fixture-only | `test_review_releases_one_identical_request_once_*` |
| Tool version pinning and version diff | fixture-only | `test_revocation_and_a_changed_manifest_*` |
| Machine credential for collectors; Ed25519-signed event batches | fixture-only | `tests/test_machine_credentials.py` (4) |
| Machine credential for agent runtimes; signed decision requests bound to one agent | fixture-only | `tests/test_machine_credentials.py` (`test_an_agent_runtime_*`, `test_a_signed_decision_request_is_refused_*`) |
| Run timeline with stated gaps; collector coverage | fixture-only | `test_run_view_separates_requested_decided_and_observed_*`, `test_the_decision_does_not_depend_on_the_content_flag` |
| Alert from a denial, incident, pause what-if, second-person review | fixture-only | `test_denied_proposal_becomes_an_incident_*`, browser test |
| Document access checked before retrieval and before rendering | fixture-only | `test_document_access_is_checked_before_retrieval_and_again_before_rendering` |
| Memory as reviewed, expiring, append-only revisions that can be restored | fixture-only | `test_memory_is_a_proposal_until_a_second_person_approves_*` |
| AI component records with approval pinned to a digest; provider view | fixture-only | `test_a_component_approval_is_pinned_*`, `test_vendor_view_*` |
| Structured claim check for the assistant (record, field, value, revision; unrelated citation withheld; conflicts flagged) | fixture-only; compares with stored records, not truth | `tests/test_retrieval.py` |
| ML-BOM reading: machine-learning components of an operator-supplied CycloneDX document, metadata only | fixture-only | `tests/test_ai_mlbom.py` |
| SPDX 3.0.1 AI profile reading: AI and dataset packages of an operator-supplied JSON-LD document, metadata only, not validated | fixture-only; no document from a real tool read | `tests/test_ai_spdx_ai.py` |
| Cloud resource identifiers from operator-supplied listings (three formats), with export age, owner-tag gaps and identifiers missing from the newest export | fixture-only; no file from a real cloud command read; no link to agents; not coverage | `tests/test_ai_cloud.py`, `tests/e2e/flow.mjs` |
| Person-declared links between a registered agent and a listed cloud resource (declare, withdraw, history kept) | fixture-only; declared by one person, never observed or checked; read by nothing else | `tests/test_ai_cloud.py`, `tests/e2e/flow.mjs` |
| Document access history: rule revisions and the checks that named a document | fixture-only; a check is not a read | `test_a_documents_access_rule_and_the_checks_*` |
| Read-only evaluation of thirteen of sixteen AI rules, with guards and undecided states | fixture-only | `tests/test_ai_rules.py` |
| Destination history; usual ranges per agent; related records for an alert | fixture-only | `tests/test_ai_rules.py`, `tests/test_ai_baselines.py` |
| Rules AI-13 to AI-15, labelled evaluation, policy-history replay | planned | none |
| AI inventory in the graph projection and the RDF view, declared edges only | fixture-only | `tests/test_ai_graph.py` |
| Kept snapshots, as-of view, snapshot comparison, deterministic what-if (six scenarios) | fixture-only | `tests/test_ai_whatif.py` |
| Grant history: every recorded, changed or revoked delegation kept as an append-only revision; grants as recorded at a past time | fixture-only | `test_a_replaced_or_revoked_grant_stays_readable_in_its_history` |
| Observed-use edges, probabilistic trials, stale-index scenario | planned | none |
| Console: twelve views with deep links; command-center summary (`packages/aigov/overview.py`) | fixture-only (see Console views for what each view leaves out) | `test_the_overview_counts_stored_rows_*`, `tests/e2e/flow.mjs` |
| Specialist registry: 17 of 20 wired to tested read-only functions | fixture-only | `tests/test_ai_specialists.py` |
| Framework reference identifiers with proposed rule links; a person can accept or reject a link per tenant (`POST /ai/frameworks/links/review`, append-only, tied to the catalog version) | fixture-only; a review is an opinion, no link has evidence | `tests/test_ai_frameworks.py` |
| Sector profiles: 3 of 16 exercised with synthetic records | fixture-only; 13 are templates | `tests/test_ai_sectors.py` |
| Integration contracts (5 proposed, unconfirmed) with fixture adapters; inert proposal export | fixture-only; off by default | `tests/test_ai_integrations.py` |
| Export of AI records as a verifiable bundle, with the history of stored exports | fixture-only; bounded by a window and a row limit; not measured at the limit; no audit entries in the bundle | `tests/test_ai_export.py` |
| NIST CSF 2.0 functions and categories; MITRE ATLAS 5.6.0 tactics, techniques and sub-techniques (identifiers and names, read from the publishers on 2026-12-20) | fixture-only; no CSF subcategories; no ATLAS descriptions, mitigations or case studies; six proposed links to ATLAS, none reviewed | `tests/test_ai_frameworks.py` |
| Contract confirmed by another system | planned | none |

Test names are abbreviated; see `tests/test_ai_governance.py`.

## Not built

Routes from the request that do not exist: `/ai/policies` (the policy is code, versioned by
`AI_POLICY_VERSION`), `/ai/rules/{id}/replay` against an earlier policy, `/ai/tools/{id}/versions` as its own route, and an
OpenTelemetry mapping. The twelve views are tabs of the AI activity page rather than separate pages, and each says what it does not show: see "Console views". No row in the
table above is more than fixture-only: nothing here has run against a real agent, a real provider or real tenant data. See
[the checkpoint](evolution/ai-governance-checkpoint.md) for the ordered list and the open decisions.

## Measured, and not measured

### Event intake

**Stored in sets since the owner decision of 2026-12-29.** A batch is validated in its own order, then stored with one
read of what is already stored, one insert for the new events and one statement for their runs (plus the one update
per agent and the audit entry there were before). A test sends the same events as one batch and one at a time and
compares what is left: runs, events, last-seen times, quarantine, conflict entries and AI-01 alerts. One run of
`make perf-ai-intake` with the commit before and one with the change, in turn on one scratch database at migration
0035, 8 batches a row, same 4 vCPU container:

| Batch | Before, median | After, median | Events per second, before / after |
|---|---|---|---|
| 1 event, signed-in person / signed | 13.0 / 13.1 ms | 11.2 / 11.1 ms | 77 / 90 |
| 100 events, signed-in person / signed | 224 / 226 ms | 20.5 / 20.9 ms | 447 / 4,890 |
| 2,000 events, signed-in person / signed | 3,426 / 3,366 ms | 159 / 167 ms | 584 / 12,553 |

Signed batches of 100 from several processes at once, events per second over the whole measurement, before / after:

| What the collectors share | 1 process | 4 processes | 8 processes |
|---|---|---|---|
| Nothing: a run per collector, agent not in the inventory | 735 / 3,137 | 3,052 / 13,509 | 2,552 / 15,312 |
| One agent that is in the inventory, a run per collector | 638 / 3,655 | 2,901 / 12,505 | 2,547 / 14,689 |
| One run for all collectors | 651 / 3,435 | 808 / 12,865 | 846 / 11,369 |

One run each, so the figures rank the two paths and do not fix a rate. The queue on a shared run that the section
below describes is no longer visible: a run is now locked for one statement per batch, not from its first event to the
commit. The older sections below describe the event-by-event path and are kept as measured.

Measured 2026-12-22 with `scripts/ai_intake_perf.py` (`make perf-ai-intake`), two runs on the same 4 vCPU container, a
database migrated from empty to 0031, one synthetic tenant, one client in-process (no network hop, no TLS). Every
event is new (the insert path). The two paths take turns batch by batch. The figures are the range of the two runs' medians.

| Batch size | Imported by a signed-in person, median ms | Signed with a machine key, median ms | Events per second |
|---|---|---|---|
| 1 | 9.4 to 10.3 | 10.0 to 10.5 | about 100 |
| 100 | 199 to 228 | 214 to 231 | 430 to 500 |
| 2,000 (the limit of one batch) | 1,869 to 2,087 | 1,923 to 2,135 | 940 to 1,070 |

- The signature check is not distinguishable from the noise: the two paths differ by less than the spread between
  batches of one path (a 100-event batch took between 104 and 367 ms within one run).
- The cost is the number of statements: five round trips to the database per new event (profiled: 2,504 statements for
  500 events), about 1 to 2 ms per event. Sending them in sets, as finding alerts are since D-11, was not tried and would
  need a decision because the order of merges into a run would have to be kept.
- One batch of 2,000 took 8.7 s once (the others 1.8 to 2.2 s); the cause was not found.
- Not measured: a network hop, duplicate or conflicting events, a tenant that already holds millions of events,
  refused requests.

**Several collectors at once, and a queue found and removed (2026-12-22).** Signed batches of 100 new events sent by
1, 4 and 8 processes together to one tenant, each process its own application instance, one run of the script before
the change and one after. Events per second over the whole measurement:

| What the collectors share | 4 processes, before | 4, after | 8 processes, before | 8, after |
|---|---|---|---|---|
| Nothing: a run per collector, agent not in the inventory | 2,070 | 1,104 | 1,708 | 2,134 |
| One agent that is in the inventory, a run per collector | 339 | 2,229 | 305 | 1,752 |
| One run for all collectors | 365 | 417 | 378 | 465 |

- Found: every stored event updated its agent's `last_seen_at`, which held the agent's row until the batch committed.
  Collectors reporting for the same agent therefore waited for each other's whole batch (one batch waited 10.6 s).
  Now each agent is updated once, at the end of the batch, with the latest time among the events stored; the stored
  value is the same (a test covers order within a batch, an older event and a repeat).
- Not changed: every event also updates its run, in order, so collectors that report into one run still queue
  (bottom row, one batch waited 5.6 s). Several collectors writing the same run at the same time should be rare; if
  it is not, the run could be updated once per batch too, which would change how its version number counts.
- The first row changed by a factor of two between the two runs with no code difference in its path: read these
  figures as "about 1,000 to 2,000 events per second on this machine", not more precisely.
- With one process the same batches took 300 to 550 ms in these runs (180 to 340 events per second), slower than the
  single-client table above; the tenant here also holds the synthetic freight inventory.

### Authorization

Measured 2026-12-20 with `scripts/ai_perf.py` (`make perf-ai`), results written to `var/ai_perf.json` (not committed).
One run on one machine: 4 vCPU container, Python 3.13, PostgreSQL 16 on the same host with default settings, a
database migrated from empty for the run, synthetic tenants holding the freight inventory (a dozen inventory rows
each). Calls go through the application in-process (routing, auth, RLS session, middleware): no network hop, no TLS.
`SHADOW` mode, warm-up calls first, then 600 samples per row. "8 processes" means eight application instances, each
with its own database connections, started together.

| `POST /ai/decisions` | Layout | Tenants | p50 ms | p95 ms | p99 ms | max ms | requests/s |
|---|---|---|---|---|---|---|---|
| allowed | 1 client | 1 | 18.1 | 22.9 | 26.9 | 125.5 | 54 |
| allowed | 8 threads, 1 process | 1 | 168.1 | 196.8 | 219.9 | 290.9 | 47 |
| allowed | 8 processes | 1 | 32.9 | 44.3 | 50.5 | 59.9 | 229 |
| allowed | 8 processes | 8 | 26.7 | 40.8 | 46.1 | 56.2 | 263 |
| denied, alert in the same transaction | 1 client | 1 | 20.2 | 25.5 | 29.0 | 35.3 | 49 |
| denied, alert in the same transaction | 8 threads, 1 process | 1 | 183.0 | 208.3 | 277.1 | 297.9 | 43 |
| denied, alert in the same transaction | 8 processes | 1 | 50.3 | 61.2 | 80.3 | 98.7 | 156 |
| denied, alert in the same transaction | 8 processes | 8 | 33.5 | 52.6 | 306.1 | 327.4 | 192 |

Single calls on the first tenant after those runs (4,067 decisions, 2,030 alerts, 6,102 audit entries): rule
evaluation over 24 hours 54.4 ms, one stored what-if 49.5 ms, the dependency view 17.6 ms.

What the layouts show:

- Eight threads in one Python process are slow (p95 about 200 ms) and no faster in total than one client. Eight
  processes on the same tenant are not (p95 44 to 61 ms, about four times the throughput). The earlier slow result
  was therefore the single process, not the database: a deployment needs one worker process per core, not threads.
- Every decision appends to its tenant's audit chain, and a per-tenant advisory lock orders those appends. Its cost
  is the difference between one tenant and eight under eight processes: p95 44 against 41 ms for an allowed request,
  61 against 53 ms for a denied one. It is visible and not the limit at this load.
- The 306 ms p99 in the last row is a handful of slow calls in one run on a 4 vCPU machine running eight application
  processes and the database together. It was not investigated and one run cannot say whether it repeats.

A later comparison (2026-12-25, same machine, four processes, 400 samples a row, the version before the graph was
widened against the current one, run alternately): the check that queues a projection on a first request had been
placed after the audit entry, inside the tenant's audit lock. With four processes on one tenant a denied request's
median went from 12 to 14 ms to about 16.7 ms in three rounds out of three; one client and eight-tenant rows did not
move. The check now runs as one statement before the decision is stored. After that, two alternating rounds gave 12.3
and 13.0 ms against 12.6 and 14.8 ms for the earlier version: no difference this measurement can show. The table
above was not re-run and still describes the earlier version.

**The audit lock, reworked (owner decision of 2026-12-29).** On request paths the audit entries of a request are now
held and appended in one step just before the commit (`packages/core/audit.py`), so the tenant's audit lock covers
that step and the commit and no longer everything the request does after its first entry. Three alternating rounds of
`make perf-ai` with the commit before and with the change, eight processes, 400 samples a row, one scratch database:

| `POST /ai/decisions`, 8 processes | Before, p50 / p95 ms | After, p50 / p95 ms |
|---|---|---|
| denied, one tenant | 42.1 / 54.0, 47.9 / 55.9, 48.6 / 62.5 | 33.2 / 47.6, 34.2 / 52.1, 37.0 / 55.2 |
| allowed, one tenant | 31.3 / 42.3, 31.1 / 42.0, 27.5 / 37.3 | 26.8 / 38.1, 27.0 / 39.2, 28.7 / 42.7 |
| denied, eight tenants | 31.4 / 46.5, 30.0 / 45.2, 30.6 / 45.4 | 27.7 / 41.2, 30.0 / 45.4, 28.3 / 39.9 |

A denied request on a shared tenant was faster in three rounds of three (it writes two entries and an alert, so it
held the lock longest). An allowed request was faster in two of three, which this measurement cannot call a change.
One client and eight threads in one process did not move. The single-tenant rows are still slower than the
eight-tenant rows: the chain keeps one writer at a time per tenant, by design.

Against the proposed pilot targets:

- p95 authorization under 100 ms: met in every layout except eight threads in one process. Measured on one small
  machine with tiny tenants; unverified with a network hop, TLS, a large inventory or a long audit chain.
- p95 ingestion to alert under 10 s: an AI alert is written in the same transaction as the denied decision, so for
  this path the time to alert is the decision time above. Since 2026-12-29 one rule (AI-01) raises its
  alert from an imported event, in the transaction that stores the event, so its time to alert is the import time;
  that was not measured separately.
- Precision at least 90 % and recall at least 85 %: unverified. No labelled data exists.
- Deterministic prohibited fixture cases denied, zero isolation failures, audit linkage of local effects, no
  duplicate effects: checked by tests on synthetic fixtures (`tests/test_ai_governance.py`, `tests/test_isolation.py`).

Not measured: `LOCAL_ENFORCE`, a network hop or TLS, a tenant with a large inventory or a long audit chain, more
than eight clients, event import throughput, storage growth, operating cost at any real volume. Passing synthetic
tests does not establish production readiness.

## AI inventory in the graph and the RDF view

Agents, tools, destinations and delegations are projected into the graph and mapped to the draft `ai` ontology
module (`ontologies/ai/ai.ttl`). By owner decision of 2026-12-22 the graph (`projection-3.6`) and the RDF view
(`semantic-mapping-1.5`, module version 1.1.0) also hold components, document records, linked cloud resources and
the "requested" edges described below.

| Edge | From, to | Meaning |
|---|---|---|
| `RUNS_ON` | agent, asset | where the inventory says the agent runs |
| `ACTS_AS` | agent, identity | the inventory identity named for the agent |
| `DELEGATES_TO` | delegation, agent | the agent the delegation was recorded for |
| `DELEGATED_BY` | delegation, identity | the delegator, when the record names an inventory identity |
| `NARROWS` | delegation, delegation | the delegation it was derived from |
| `PERMITS_TOOL`, `PERMITS_DESTINATION` | delegation, tool or destination | what the delegation names |

| `USES_COMPONENT` | agent, component | an imported component document names the agent as using the component |
| `MAY_RETRIEVE` | agent, document record | the document record names the agent as allowed to retrieve it |
| `STATED_LINK` | cloud resource, agent | a person stated that the agent runs on, or uses, the listed resource |
| `REQUESTED_TOOL`, `REQUESTED_DESTINATION` | agent, tool version or destination | at least one decision was asked from this service for the pair |

Every edge except the last two is a declaration (`asserted`, `core:Declared`), never an observation: a permitted
tool was not thereby called, a listed component was not thereby loaded, and nothing was thereby sent.

The two "requested" edges are the only AI edges derived from behaviour the platform recorded. Each is derived from
stored decisions (`asserted` false, `core:Inferred`, rule `ai-decisions-requested`) and says one thing: the agent
asked this service for a decision about that tool version or destination at least once, whatever the answer was. A
denied request gives the edge too. It does not say the tool was called or that anything was sent, and an agent that
does not ask leaves no edge, so a missing edge is not "unused". The edge carries the time of the first request and
no count, so it changes only when a pair is requested for the first time; that first request queues a projection.
A request that names a tool version or destination the inventory does not hold gives no edge and queues nothing.
Two gaps: a decision stored before its agent was in the inventory is not counted (the edge then dates from the next
request), and a first request made while another projection is being read can be missed until the next projection.

Nodes carry identifiers, versions, states, labels and limits only: no purpose, task, prompt, manifest or component
digest, supplier, license, provenance text, source reference, account, owner tag or model field, and no document
content. A component's approval state reads `approval_outdated` once its stated digest is no longer the approved one,
as in the API. A cloud resource is a node only while a person's link to an agent stands; the rest of a listing stays in
the inventory view. Such a node is named by its type and the first characters of the digest of its identifier; no part
of the identifier is shown, because any segment of it can hold an account, a subscription or a project. The cloud
links view shows the same label next to the full identifier. Runs, events, decisions, retrieval checks and memory are not nodes. A decision never reads the
graph; it reads PostgreSQL, so a late projection cannot grant anything. Changes to these records queue a
whole-tenant projection.

Left as it was: the dependency view, snapshots and what-if (`ai-snapshot`, `ai-whatif`) still read the four declared
kinds only, and no rule, score or decision reads the new nodes or edges.

## Snapshots, as-of views and what-if

Agents, tools and identities are updated in place, so an earlier state of the whole inventory exists only if
someone kept a snapshot. Delegations are the exception since migration 0026: every import that changes a grant's
limits and every revocation adds a row to `ai_delegation_revisions` (append-only, dated by the server, limits
only: no purpose text). An identical re-import adds nothing. `GET /ai/delegations/{id}/history` lists the
revisions with the fields that changed; `GET /ai/dependencies?as_of=` adds `delegations_as_recorded_then`, the
grants as they were recorded at that time. That is what was recorded, not what was used, and grants that existed
before migration 0026 start with one revision dated at their creation.

| Route | What it does |
|---|---|
| `GET /ai/dependencies` | the declared inventory now (agents, tools, destinations, delegations, the identities they name, services on the agents' assets), its digest, and how many graph projections are waiting |
| `GET /ai/dependencies?as_of=` | the newest kept snapshot at or before that time, with a note that changes between the two are not recorded; with none, `available: false` and the reason. Nothing is reconstructed |
| `POST /ai/snapshots`, `GET /ai/snapshots` | keep a labelled snapshot (analyst; at most 50 per tenant; never replaced) and list them |
| `GET /ai/snapshots/compare?a=&b=` | added, removed and changed records by reference |
| `POST /ai/simulations`, `GET /ai/simulations` | one what-if, stored with snapshot version and digest, model version and the moment judged |

A what-if (`ai-whatif-1.2` now) removes one record and applies the same rules to both states:

- a delegation rests on its agent (active, approved), the agent's identity and the delegator identity when named
  (active), and the delegation it narrows; it must be inside its validity and not revoked;
- a task is met while one delegation recorded for it is usable; it is "met with less" when a tool or destination
  it had is no longer available; a cycle of delegations is unusable and reported as such.

Scenarios: paused agent, revoked delegation, unavailable identity, unavailable destination, unavailable tool, and
(since 1.2) one tool unavailable to one agent. The last removes the tool from that agent's delegations only: other
agents keep it, so a task is "met with less" only when no other agent's usable delegation for it still names the tool,
and the result lists the agent's own usable delegations that name it. It needs `agent_ref` in the scenario; the other
kinds refuse one.
"Stale retrieval index" is refused as not modelled: no index is recorded.

Hand-calculated cases in `tests/test_ai_whatif.py`: chain, diamond (shared parent and shared service counted
once), cycle, isolated agent, redundant pair, direction of the chain.

What a result does not say: it is not a prediction and has no probability. Reachability is unknown; recovery
time is unknown (`estimated_recovery: null`); the effect on a business service is unknown, because no record says
a service depends on an agent (services are listed only when an asset hosting an affected agent supports them).
A run pauses, revokes and changes nothing, and no approval of one authorizes an action.

## Specialists

`GET /ai/specialists` lists twenty named functions (seventeen wired to a tested handler); `POST /ai/specialists/{id}/run` runs one (analyst). A specialist
is a read-only function, not an agent: typed input only, one audit entry and no other write, no call to a model,
network or tool, no call to another specialist, no retry. A result is a suggestion and is labelled so; a late result
(past the time budget) is not delivered, and a result missing a declared key is an error.

| Available (wired to a tested function) | Not available, with the reason shown |
|---|---|
| inventory reconciliation, vulnerability prioritization, identity and delegation review, AI event analysis, tool and component governance, data protection, incident timelines, dependency analysis, simulation, compliance mapping, independent verification (audit chain), governance checks | threat summaries (no threat reporting is loaded), cloud evidence (no parser, no connector), mitigation planning (a person writes a plan, by design), executive summaries (no generator) |

## Framework references

`GET /ai/frameworks` (`packages/aigov/frameworks.py`). Identifiers and titles only, read from the publisher's page on
2026-12-20: OWASP Top 10 for LLM Applications 2025, OWASP Top 10 For Agentic Applications 2026, and the four function
names of NIST AI RMF 1.0; the six functions and 22 categories of NIST CSF 2.0 (from the text of NIST CSWP 29, no
subcategories); and the sixteen tactics and 170 techniques and sub-techniques of MITRE ATLAS 5.6.0 (catalog
`ai-frameworks-2026.12.3`). The ATLAS list is `fixtures/public/atlas/atlas_identifiers.json`, derived from the
publisher's data file: identifiers, names, tactic membership and parent technique only, with both hashes and the
Apache-2.0 licence recorded in `SNAPSHOT.json`. Descriptions, the 35 mitigations and the case studies are not
loaded, and the source file marks itself deprecated, so a newer release may differ. Six rules have a proposed link
to an ATLAS technique. Those links relate a rule to a technique by the maintainers' reading; no AI event, decision
or alert is mapped to a technique, and nothing says a technique was observed. Because the catalog version changed,
a link review made for `2026.12.2` is shown as an earlier review and the link is proposed again. ATT&CK and
D3FEND are the already loaded reference subsets. Every link from an AI rule to an item is the maintainers'
proposal. A person with the review permission can accept or reject a link for their tenant; that is an opinion
tied to the catalog version, with no evidence attached, and `verified_links` stays 0.
Nothing states conformance or certification. OWASP content is CC BY-SA 4.0 per the site footer "unless otherwise
specified"; the licence statement inside the documents was not read.

## Sector profiles

`GET /ai/sectors` (`packages/aigov/sectors.py`): sixteen proposed profiles with service classes, safety constraints,
data classes, suggested evidence, resilience indicators and one synthetic exercise. Sector names are as listed on the
CISA sector page on 2026-12-20; where this project's brief used another name it is kept as `also_called`
("Government Services and Facilities Sector", "Water and Wastewater Sector", "Nuclear Reactors, Materials, and Waste
Sector"). All sixteen are `exercised` (catalog `sector-profiles-2026.12.2`): a test in `tests/test_ai_sectors.py` runs
each exercise through the platform's own services with synthetic records. `exercise_uses` names the function at the
centre of each one:

| Sectors | What the exercise runs | What the test checks |
|---|---|---|
| Transportation, Financial Services | authorization decisions | a prohibited request is denied; a held request cannot be released by its requester |
| Healthcare, Chemical | retrieval check | a record outside the agent's permission is withheld with one outward reason |
| Information Technology, Communications, Commercial Facilities, Emergency Services, Food and Agriculture | AI what-if | a declared fallback is told apart from none; recovery stays unknown |
| Critical Manufacturing | component approval | an approval pinned to another digest does not match |
| Defense Industrial Base, Government Services and Facilities | delegation revocation and expiry | the same request is refused afterwards; the shadow rule lists it and raises nothing |
| Dams, Nuclear | control evidence | submitted evidence leaves the control `unknown`; undated evidence and a review by its submitter are refused |
| Energy, Water | plan simulation and review | the author cannot approve; a plan naming an OT asset is denied before simulation |

"Exercised" says a test ran the exercise with synthetic records. It does not say the profile fits a sector: the
service classes, evidence and indicators are still proposals nobody in any sector has reviewed, each exercise has one
actor (so a second person's acceptance is never shown), and no exercise has an HTTP route or a console button.
None describes a real facility or states what a sector requires.

## Integration contracts

`GET /ai/integrations` (`packages/aigov/integrations.py`). Off by default (`ACIP_INTEGRATIONS_ENABLED`). Five inbound
contracts (Network Dynamics Engine, Critical Infrastructure Intelligence, Regulatory Intelligence Graph, AI incident
tracker, cloud ontology), version 0.1, each this platform's proposal: no sibling system was seen, and each entry lists
what is not known. `POST /ai/integrations/documents/check` validates one local document and stores nothing.

| Mapped | How |
|---|---|
| Tenant | `tenant_ref` must equal the reading tenant's slug, else the whole document is refused |
| Version | same major version is read, another is refused with the supported one |
| Identifiers | each contract has a record key; a repeated key is rejected; cloud records keep provider and account in the key |
| Units | an explicit `unit` from a closed list; another unit rejects the record |
| Timestamps | must carry an offset |
| Evidence status | `declared`, `observed`, `inferred` or `simulated`, kept as the source gave it; anything else rejects the record |

`GET /ai/integrations/aegis-t2a/proposals/{plan_id}` returns one plan as an inert document (version 0.2):
`inert: true`, target references, a digest of the rationale instead of its text, and whether it was simulated and
reviewed. "Reviewed" means that a person's review of the plan as it stands is on record, whatever it decided; a plan
that was only simulated is "not reviewed". The document has no field for a token, an endpoint, a command or a
credential, not even an empty one, is sent nowhere, and leaves the plan untouched. A review recorded here is a review
of the proposal and its simulation only.

### Bounded answers of the provider comparison and the baselines

`GET /ai/vendors` and `GET /ai/baselines` take `limit` (default 200, at most 5,000). Each list of the provider
comparison holds at most that many entries and `totals` gives the number in each; `complete` is `false` when a list
was cut and `null` when the read itself stopped at its cap (5,000 agents, 2,000 reported agent and provider pairs),
in which case the lists are of what was read and an agent beyond the cap can look unreported. The baselines assess
every agent with a record in the window and return the first `limit` by name, with `agents_total` and
`agents_above_usual_range`; `above_only=true` returns only agents with a count above its usual range. A count above
its range remains a prompt to look, not an alert.
