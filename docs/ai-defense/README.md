# AI defense

Documents here describe AI defense capabilities that work and are tested. A topic without a document is not built;
`docs/evolution/ai-defense-backlog.md` lists those. The AI governance layer these build on is in
`docs/ai-governance.md`.

| Document | Covers | Maturity |
|---|---|---|
| [containment.md](containment.md) | Local, reversible containment for a lease: pause an agent, suspend one delegation, block one tool for one agent, hold an agent's requests for review; release; verification | tested on fixtures and in integration; not independently validated |
| [framework-versions.md](framework-versions.md) | Stored versions of the ATLAS list from operator files: quarantine, use, going back, comparison | tested on fixtures; reader checked once against the publisher's file |
| [category-mappings.md](category-mappings.md) | A tenant's own category-to-framework mappings, proposed by one person and reviewed by another | tested on fixtures |
| [budgets.md](budgets.md) | Call budget and an optional rate per delegation | tested on fixtures |
| [autonomy.md](autonomy.md) | Levels A0 to A6, the ceiling containment asks, and generated-input property tests | tested on fixtures |
| [specialists.md](specialists.md) | Five more read-only specialists, including containment readiness for one alert | tested on fixtures |
| [threat-taxonomy.md](threat-taxonomy.md) | 20 domains, 80 categories; coverage derived from tested controls | tested on fixtures |
| [limitations.md](limitations.md) | What the platform does not do or show | |

Everything is synthetic in tests and demonstrations. Nothing outside the application is changed by any of it.

## The first slice, end to end

`tests/test_ai_defense_slice.py` walks the 24 steps of the directive's first vertical slice through the API on synthetic
records: framework snapshots, inventory, a denied request with its alert, the rule's framework links, an incident, the
graph, a what-if, a pause with authorization, release, verification, exports, coverage, and another tenant seeing none
of it.

To see it in the console: start the stack in LOCAL_ENFORCE with the AI demo seeded (`make demo-ai`), then under
AI activity: Incident workspace (the denied request), Response review, Containment (propose as analyst, authorize as
approver, apply and release as analyst, verify as approver), Governance, Risk coverage and Exports.

What the walk does not show: the framework files are bundled subsets with digests, not fetched; the relation to a
framework record is the rule's proposed link, not an observation; the pause constrains only requests sent here.
