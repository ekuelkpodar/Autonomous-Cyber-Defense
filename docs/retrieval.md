# Answers from your records

Status: **fixture-only**, tested on the synthetic demo tenant with the mock provider.

`POST /api/v1/assistant/answers` takes a question (at most 500 characters) and either restates the
matching records, each sentence with its source, or abstains. Console: *Ask your records*.

## How it works

1. **Retrieve** (`lexical-1`). The question is reduced to at most 12 search words; filler words are
   dropped and identifiers such as `CVE-2021-44228` or `demo-web-01` are kept whole. Eight constant
   queries on the tenant connection read assets, alerts, findings, incidents, controls, obligations,
   evidence and events whose text
   contains a word (the newest 50 per kind). Records are ranked by how many of the words they contain,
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

## What it does not do

- It does not understand the question. "Which assets are *not* patched" matches records that contain
  "patched". Synonyms do not match.
- The check is lexical. It catches a wrong identifier; it cannot tell whether a sentence is a fair
  reading of a record. No answer-quality measurement exists: the six fixed questions in
  `tests/test_retrieval.py` check behaviour (cites or abstains), not usefulness.
- It is not complete: only records containing a search word are read, and only the newest 50 per kind.
- It reads no documents, graph paths, ontology or reference feeds. A control or obligation is found by
  its reference, title and description, but its status is derived on every read and is deliberately not
  restated in an answer; open the Controls page for it.
- The text matching is not indexed. On a 10,000-asset, 100,000-event synthetic tenant an answer took
  about 80 to 510 ms (one run, see `docs/performance.md`); larger tenants have not been measured.
- No real model has been connected. Doing so is owner decision D-7; the redaction step and this check
  would apply, but neither has been evaluated against a real model's output.

## Privacy

The question and the answer are not stored. The audit entry (`agent.answer`) holds the outcome and
counts only. Nothing is sent outside the platform.
