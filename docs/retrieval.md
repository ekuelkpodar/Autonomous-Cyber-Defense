# Answers from your records

Status: **fixture-only**, tested on the synthetic demo tenant with the mock provider.

`POST /api/v1/assistant/answers` takes a question (at most 500 characters) and either restates the
matching records, each sentence with its source, or abstains. Console: *Ask your records*.

## How it works

1. **Retrieve** (`lexical-1`). The question is reduced to at most 12 search words; filler words are
   dropped and identifiers such as `CVE-2021-44228` or `demo-web-01` are kept whole. Constant
   queries on the tenant connection read assets, alerts, findings, incidents, controls, obligations and
   evidence whose text contains a word (the newest 50 per kind). Events are found in two bounded ways: by
   whole words (source, class, outcome, event id, attributes) among the newest 20,000 events, and, across
   all time, for assets the question matched. Two more sources are read only when the question names something
   exactly: a loaded advisory whose identifier appears in the question (words never match reference data), and,
   for a named asset, the services that rely on it through declared dependencies (read from PostgreSQL; not
   read when the network is over the request limit of 5,000 nodes, which the answer then says). Records are ranked by how many of the words they contain,
   plus one if a word is exactly the record's own identifier; 8 are used, taken in turn from each
   record kind so that many records of one kind cannot crowd out the others. No embedding, no model, no external call.
2. **Compose.** The records go through the agent gateway as a `grounded_answer` request. The gateway
   has no tools. The only provider is the deterministic mock, which writes one sentence per record
   from structured fields and does not read the question or any free text.
3. **Check.** Every claim must cite a retrieved record, name at least one value of each record it
   cites, and mention no CVE id, fixture id or IP address its records lack. One failure withholds the
   whole answer.

## When it abstains

No searchable word; no matching record; provider disabled or failed; output not in the schema; a
citation outside the retrieved records; a claim that fails the check. The response says which, and
still lists what was found.

## Structured facts (`structured-1`)

On top of the lexical check, every claim must carry assertions, each naming a cited record, one of its
fields, the value stated, and the digest of the record as it was sent to the provider (after redaction).
The server compares each with its own copy:

| Problem | Result |
|---|---|
| a claim with no assertion | withheld |
| a cited record that none of the claim's assertions rests on (permitted to read, but unrelated) | withheld |
| an assertion about a record the claim does not cite | withheld |
| a digest other than the retrieved record's (another revision) | withheld |
| a field the record does not have, or a value it does not hold | withheld |

An answered claim lists the compared fields as `checked_facts`. If another retrieved record of the same
kind names the same item and holds a different value for a compared field, the claim is marked
`conflicting_evidence` and the pair appears in `conflicts`; neither record is preferred. Tenant scope and
the permitted set are unchanged: only records the source queries returned on the tenant connection can be cited.

This compares stated fields with stored records. It does not check that the records are true, nor that
the sentence around the facts is a fair reading of them.

## What it does not do

- It does not understand the question. "Which assets are *not* patched" matches records that contain
  "patched". Synonyms do not match.
- The check is lexical. It catches a wrong identifier; it cannot tell whether a sentence is a fair
  reading of a record. No answer-quality measurement exists: the six fixed questions in
  `tests/test_retrieval.py` check behaviour (cites or abstains), not usefulness.
- It is not complete: only records containing a search word are read, and only the newest 50 per kind.
- It reads no documents or ontology, and no graph path other than the dependents of a named asset. An
  advisory passage says the loaded data is a subset and does not say whether you are affected. A control or obligation is found by
  its reference, title and description, but its status is derived on every read and is deliberately not
  restated in an answer; open the Controls page for it.
- An event older than the newest 20,000 is found only through an asset the question names. The window
  is fixed and is stated in every answer.
- Assets, alerts and findings are matched by words among the newest 100,000 of each. An older asset is
  found by its exact identifier (as typed, in lower or in upper case); an older alert or finding through an
  asset the question matched; a finding also through the exact identifier of its advisory. A word of an
  older record's name or title alone does not find it. No tenant of that size has been measured.
- The text matching of the other record kinds is not indexed. Measured once each (see
  `docs/performance.md`): about 80 to 510 ms at 10,000 assets before the event change, and 135 to 230 ms at
  40,000 assets and 400,000 events after it. Larger tenants have not been measured.
- No real model has been connected. Doing so is owner decision D-7; the redaction step and this check
  would apply, but neither has been evaluated against a real model's output.

## Privacy

The question and the answer are not stored. The audit entry (`agent.answer`) holds the outcome and
counts only. Nothing is sent outside the platform.
