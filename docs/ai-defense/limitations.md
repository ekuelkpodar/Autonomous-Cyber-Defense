# Limitations

- The platform decides only requests that are sent to it. It observes no agent runtime by itself and constrains no
  agent that bypasses it.
- A pause, a denial or an allowed demo effect changes rows in this application's database and nothing else.
- All AI records in tests and demonstrations are synthetic. No detection quality (precision, recall) has been
  measured on representative labelled data.
- Framework data is bundled as subsets or derived lists; see `docs/ai-governance.md`. No alert is mapped to an ATLAS
  technique.
- A what-if is a statement about declared records, not a prediction.
- No capability is independently validated or operationally approved.
- No claim of complete protection is made, and none would be true.
- Scale is measured on one machine with synthetic records up to 10,000 agents, a million events and, separately, a
  million decisions (`docs/performance.md`). Reads that stop at a cap say so; the dependency view and the RDF view
  refuse a tenant of that size on the request path, and a shapes check of its RDF export did not finish in the time
  given to it.
- A tenant's statement about a risk category (owner, residual risk, not applicable) and its category mappings are
  people's statements. The platform assesses no residual risk.
- Generated tests cover event intake, decisions, the what-if model and requests during each of the four containments; they found defects that the example
  tests had not, and passing them does not show that none remain.
- Isolation between tenants is swept over every route the application declares, with another tenant's ids in bodies,
  paths and id parameters (`tests/test_reference_sweep.py`, `tests/test_ai_isolation_sweep.py`). The sweeps look for ids,
  not for other text of a record, and they use fixed setups: one defect was found this way, and a second of the same kind
  only by generated request bodies in a random round (`make hunt-bodies`). Passing them does not show that none remain.
