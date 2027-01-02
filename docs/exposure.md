# Exposure per service, the patch review queue and the reach of an incident

Three views, all derived on each read from PostgreSQL on the tenant connection and never stored
(`packages/risk/exposure.py`). They use the same declared dependency network as the structural measures.

## Exposure per service (capability 038)

`GET /api/v1/exposure/services`, shown on the console's Exposure queue page under "By service".

For each business service: the open findings on the assets it declares as supporting it, and, apart from those, the open
findings on assets it rests on through declared dependencies. Each side gives open findings, candidates, known-exploited
(KEV-listed) open findings, assets with an open finding, internet-exposed assets with an open finding, and the highest
latest heuristic score.

What it is not:

- A candidate (the version could not be compared with the affected range) is never counted as exposure. It is listed
  so that it is not lost.
- An open finding says a version is in an affected range. It does not say the asset can be reached or was used.
- A dependency is what the inventory declares; none is observed.
- The order is a sort for reading (known-exploited first), not a ranking of risk. The score is a heuristic, not a
  probability.
- Assets no service declares are in no row; they and their open findings are counted in `not_in_any_service`.
- Above 20,000 open or candidate findings nothing is summarised (`complete: null` with the reason), because a part
  would give every service a number that looks complete.

## Patch review queue (capability 037)

`GET /api/v1/patch-reviews`, shown on the Exposure queue page as "Patch review queue".

Open findings grouped by the software and version they are on, across assets: the vulnerabilities (known-exploited
ones first), the assets (internet-exposed ones first), the services declared on those assets, the highest latest
heuristic score, and any review plan already open for them. The order is known-exploited first, then the score, then
the number of assets. It is a sort for reading, not a schedule.

`POST /api/v1/patch-reviews/drafts` with an item's `key` drafts a plan of the registered internal action type
`open_patch_review` for the person who asks (permission `plan.write`). It is an ordinary plan: the policy engine checks
it, it is simulated, and a second person reviews it. The same item drafts the same plan again; a changed item drafts a
new one. A plan names at most 50 assets and the answer says how many it leaves out.

What it is not: nothing is patched, no ticket is opened in another system, no fixed version is looked up, and no
deadline is set. The KEV catalog's due date is shown as the catalog's own field, never as this tenant's deadline. No
job drafts a review by itself.

## What an incident could reach (capability 074)

`GET /api/v1/incidents/{id}/impact`, shown on the incident page as "Services that could be affected".

Starts from the assets named by the alerts attached to the incident and lists every service that declares, directly or
through other services, that it rests on one of them: the fewest declared steps, whether a declared fallback exists on
every path, and the recovery objectives the service states.

The answer carries its own uncertainty section: alerts that name no asset, named assets no service declares, services
without stated objectives, and what is not known at all (whether an asset was compromised, whether a declared
dependency carries traffic, dependencies nobody declared, what data was read or changed, any cost). It is not a breach
determination, and with no alert attached it says there is nothing to start from rather than "nothing affected".

Every view reads at most a stated number of rows. None feeds a score or an alert; the only plan is the one a person drafts from the queue.

## Alerts on one asset from different origins (capability 022)

`GET /alerts/cross-source?hours=24` (`packages/detection/crossref.py`) puts open and acknowledged alerts side by side when they
name the same asset and rest on records from at least two origins. An origin is the source of the events linked to an alert, or,
for an alert linked to no event, what its rule reads (an inventory finding, for example). Each alert is shown with the reasons and
evidence it was stored with.

- The relation is inferred from the shared asset. Where two alerts of different origin both have a time window, the answer says
  whether they lie within the asked number of hours; where they have none, it says there is nothing to compare.
- Nothing is written: no alert, incident, label or score. A group is not an incident until a person opens one; an incident a
  person opened from the alerts is named in the group.
- Above 2,000 open or acknowledged alerts no group is formed (`complete: null` with the reason).
- This is not an XDR product. No sensor is connected; origins are the files an operator imported.

## Non-human identities and their owners (capability 044)

`GET /identities/non-human` (`packages/risk/nonhuman.py`) lists, in one answer, service and agent identities from the imported
inventory, AI agents from the AI inventory, and the machine credentials registered with this platform. An inventory identity may
state an `owner` (migration 0052); each kind is shown with how many records state one and how many do not.

- An owner is the tenant's statement in its own inventory. It is not checked against a directory, and nothing is discovered.
- A machine credential has no owner field; the person who registered it is shown. No key material is in the answer.
- A missing owner is counted. It raises no alert and feeds no score.

## Custody chain of evidence (capability 072)

`GET /evidence/{id}/custody` (`packages/core/custody.py`, table `evidence_custody`, append-only) returns the registration of an
evidence record and what was recorded since, in order:

- `accessed`: the record was read through `GET /evidence/{id}`. Lists, summary runs and exports are in the audit log instead.
- `transferred` (`POST .../custody/transfers`): a person states who holds the item now. Nothing confirms the hand-over.
- a check (`POST .../custody/checks`): the server compares the copy it holds with the registered SHA-256 and records
  `copy_matches`, `copy_differs`, `copy_missing`, or `copy_not_held` for a record registered with a location and digest only.

Only `copy_matches` is a pass, and only for the bytes held here at that moment. It does not show how the original was collected.
No image is acquired or analysed, and nothing here has been assessed for use in legal proceedings.

## Continuity objectives and exercises (capability 079)

`GET /continuity/services` (`packages/risk/continuity.py`) lists each business service with the recovery time and recovery point
objectives its inventory record states, the declared dependencies that state a longer recovery time (a conflict between two
statements, not a measurement), and its latest exercise record. `POST /continuity/exercises` adds a record (table
`continuity_exercises`, append-only): a tabletop, restore test or failover test, with the recovery time and data loss the person
states. The record keeps the objectives stated on that day, so a later change is flagged and does not rewrite the comparison.

"met" means the recorded figure was within the objective stated at the time. It is one person's record of one exercise; nothing is
run, measured or scheduled by the platform.

## Imported static-analysis results (capability 031)

`POST /imports/sarif` (`packages/connectors/sarif.py`, `packages/risk/codescan.py`) stores what an operator's SARIF 2.1.0 file
reports for a repository the operator names. Only rule, level, file, line and the file's own suppression flag are read: no message,
snippet or code. Every result is counted as stored, skipped (with the reason) or rejected (with the reason); a file above 20,000
results is refused. The same file sent again is the same import. `GET /code-scans` shows, per repository and tool, the newest
import and its difference from the one before, matched by rule, file and line (moved code shows as one gone and one new).

The platform runs no analyser and reads no repository. A result is the tool's claim. The bundled file
`fixtures/synthetic/sarif/demo_scan.sarif` is synthetic: invented tool, rules and paths.

## Backup records and restore tests (capability 078)

`POST /backups/records` stores one person's statement about a backup of a business service (table `backup_records`, append-only).
`GET /backups/services` (`packages/risk/backups.py`) sets, per service, the newest record against the stated recovery point
objective, next to the newest restore-test exercise and the last digest check of the evidence that exercise names.

No backup is held, opened or restored here, and no backup system is connected. A digest in a record is declared, never verified;
"copy matches" concerns the evidence file held here, not the backup.

## Secret metadata and rotation status (capability 049)

`PUT /secrets/records` creates or replaces the metadata of one secret by its name (`packages/risk/secrets_meta.py`): kind, owner,
where it is kept, the inventory identity that uses it, the rotation period, the last rotation and the expiry, all as the tenant
states them. `GET /secrets/records` lists them with rotation (`within_period`, `overdue`, `no_period_stated`,
`no_rotation_stated`) and expiry derived on each read.

No value is held. The contract has no field for one, an unknown field is refused, and a name that looks like a pasted secret is
refused (a guard against a mistake, not a guarantee). No secrets store is connected and nothing is rotated; "within period" means
the stated date lies within the stated period.

## Vendor assessments (capability 068)

`PUT /vendors` records a supplier. `POST /vendors/{id}/assessments` submits the tenant's conclusion about it, valid until a date,
naming at least one evidence record as its source. `POST /vendor-assessments/{id}/review` lets a person other than the author
accept or reject it, once. `GET /vendors` derives each vendor's state from its newest assessment: `accepted`, `awaiting_review`,
`review_rejected`, `assessment_expired`, `source_expired` or `not_assessed`. Only `accepted` is a pass.

An accepted assessment is two people's recorded conclusion from the named sources. It is not a certification of the vendor; the
platform contacts no vendor and does not examine what a source says.

## Access review (capability 041)

`GET /access-review` (`packages/risk/access_review.py`) lists every authorization of an identity for an asset that the imported
inventory states, with the newest review decision and its age. `POST /access-review/decisions` records a decision, `keep` or
`flag_for_removal` (table `access_review_decisions`, append-only).

A decision removes nothing, here or anywhere else: the authorization is the inventory's and stays until a later import no longer
states it. An authorization is a statement, not a record of use, and no identity provider is connected.

## Dependencies and signed provenance (capability 066)

`GET /supply-chain/components` (`packages/risk/provenance.py`) groups the software components the inventory states by package and
version across assets, with the SHA-256 each states. A tenant administrator registers the Ed25519 public key of a build system
(`POST /supply-chain/signers`; public keys only). `POST /supply-chain/attestations` accepts a DSSE envelope holding an in-toto
statement only when one signature verifies with an active registered key; the digest of the envelope, the predicate type, the
builder identifier and the subject digests are kept, and the statement is not.

A package is `attested` when its stated hash equals a subject digest of an accepted statement whose signer is not revoked.
Otherwise it is `no_statement_for_this_hash`, `no_hash_stated`, `hashes_differ_between_assets` or `signer_revoked`.

What is verified is the signature. A component hash stays a statement (the artifact is not held), and "attested" does not show
that the build was sound or what is installed. Sigstore, certificate chains and transparency logs are not supported.

## Component drift against a baseline (capability 025)

`POST /baselines` (`packages/risk/baselines.py`) records an asset's current component list as its approved baseline (table
`asset_baselines`, append-only; the newest is the baseline). `GET /baselines/drift` shows per asset what the inventory states now
against it: components added, removed, or at another version.

Drift is a difference between two statements of the inventory, not a finding. No device is contacted or managed and configuration
settings are not compared.

## Firewall rule exports (capability 017)

`POST /firewall/exports` (`packages/risk/firewall.py`) takes an operator-supplied rule list for one asset in the platform's own
format `acip-firewall-rules-1` and keeps the rule id, action, source, destination, protocol, port and enabled flag. A person other
than the importer approves an export (`POST /firewall/exports/{id}/approve`). `GET /firewall/assets` compares each asset's newest
export with its newest approved one.

It compares two documents. It does not show what a device enforces or what traffic flows, judges no rule, and writes nothing to
any device. There is no vendor parser.

## Operator-supplied documents (capabilities 013, 023, 032, 086)

Three readers take a document an operator exported elsewhere, in this platform's own JSON formats (`packages/connectors/opdocs.py`).
Nothing is fetched, a document that cannot be read is refused whole, and only allow-listed fields are kept. All tables are append-only.

- **Device compliance (023)**: `POST /devices/compliance/exports`, `GET /devices/compliance` (`packages/risk/devices.py`, format
  `acip-device-compliance-1`). The newest export is shown with its age. "Compliant" is the exporting system's own statement; no device
  is contacted or managed.
- **Lab assessment reports (032, 086)**: `POST /lab-assessments`, `GET /lab-assessments` (`packages/risk/labreports.py`, format
  `acip-lab-assessment-1`). A report is taken only for a lab, test or staging target and with an authorization reference, which is the
  importer's statement. The platform probes nothing, and a finding a later report omits is "no longer reported", not fixed.
- **Vendor file classifications (013)**: `POST /file-classifications`, `GET /file-classifications` (`packages/risk/classifications.py`,
  format `acip-file-classifications-1`). Components whose stated SHA-256 a vendor's newest export classifies as malicious or suspicious
  are listed. No file is held or examined, and a match is a lead for a person: it raises no alert.

## Encryption posture (capability 048)

`POST /encryption/requirements` declares, per asset criticality, whether encryption at rest and in transit is required;
`POST /encryption/statements` records a person's statement of one asset's posture; `GET /encryption/posture`
(`packages/risk/encryption.py`) compares the newest of each. Both tables are append-only.

Nothing is measured: no disk, certificate or key is examined. "Meets" means the statement meets the declared requirement.

## Approved exercise outcomes (capabilities 087, 090)

`POST /exercises` (`packages/risk/exercises.py`, format `acip-exercise-outcomes-1`) takes the outcome list of an exercise that was
run elsewhere with approval; a list without an approval reference is refused. `GET /exercises` lists the exercises with their
results as reported, and `GET /exercises/controls` sets the newest exercise against the controls it names.

The platform runs no exercise. A technique identifier is the exercise's own claim, and a reported gap is not a control's evidence
status or coverage.
