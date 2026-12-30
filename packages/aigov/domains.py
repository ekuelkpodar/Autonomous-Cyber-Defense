"""AI security domain registry and coverage (directive of 2026-12-29, sections 8 and 9).

Twenty domains and eighty risk categories: an internal engineering taxonomy of the maintainers, not a published
framework. A category is a name for a kind of risk; listing it here detects and prevents nothing.

Coverage is never typed in per category. Each category names *controls* (things this platform does, each with the test
file or rule that shows it), and its state per dimension is derived from them on every read. A category with no control
for a dimension is UNMAPPED there. Nothing here is above FIXTURE_TESTED: no control has been evaluated on real traffic,
independently validated or operationally approved, and the registry cannot say otherwise.

References to published frameworks are not written here either: a category shows the links of the rules among its
controls (``frameworks.py``), each with its review state. No identifier is assigned to a category directly.
"""
# ruff: noqa: E501 - the registry rows are a table; one row a line reads better than wrapped tuples
from pathlib import Path
from typing import Any

from sqlalchemy import Connection

from packages.aigov import autonomy, frameworks, rules
from packages.core.db import scalar

# .3: a delegation may state a rate. .4: two more local containments as controls (one tool for one agent; a hold for review).
REGISTRY_VERSION = "ai-domains-2026.12.4"
REVIEWED = "2026-12-29"
ROOT = Path(__file__).resolve().parents[2]
STATES = ("UNKNOWN", "UNMAPPED", "MAPPED", "PLANNED", "IMPLEMENTED", "FIXTURE_TESTED", "SHADOW_EVALUATED", "INDEPENDENTLY_VALIDATED",
          "OPERATIONALLY_APPROVED", "NOT_APPLICABLE", "DEPRECATED")
DIMENSIONS = ("catalog", "mapping", "telemetry", "detection", "prevention", "containment", "recovery", "evaluation", "operational_approval")
CEILING = "FIXTURE_TESTED"            # the highest state any control here may claim

DOMAINS = ("Prompt and instruction security", "Training data security", "Model integrity", "Model confidentiality",
           "Adversarial machine learning", "Retrieval-augmented generation", "AI agent security", "Multi-agent security", "Agent memory",
           "Tool and MCP security", "AI supply chain", "Data confidentiality", "Infrastructure", "Availability and economic security",
           "Multimodal security", "Application and output security", "Distributed AI", "Robotics and embodied AI", "Governance security",
           "Systemic AI risks")

# What the platform can receive, by kind, and the table that shows a tenant has sent any.
TELEMETRY = {"decisions": ("ai_decisions", "requests sent to the decision service"), "events": ("ai_events", "events a collector reported"),
             "documents": ("ai_documents", "document records"), "memory": ("ai_memory_revisions", "memory records"),
             "components": ("ai_components", "model and package records"), "inventory": ("ai_agents", "the declared AI inventory"),
             "audit": ("audit_log", "the platform's own audit log")}

T_GOV, T_DATA, T_SUP = "tests/test_ai_governance.py", "tests/test_ai_data.py", "tests/test_supply_chain.py"
_D = "Decided from the server's own records for requests sent to this service only."
# key: (dimension, what it does, evidence, deployment or None, limitation)
CONTROLS: dict[str, tuple[str, str, tuple[str, ...], str | None, str]] = {
    "decide.identity": ("prevention", "A request of an unregistered, inactive or unapproved agent is denied.", (T_GOV,), "LOCAL_ENFORCE", _D),
    "decide.model": ("prevention", "A request that reports a model version other than the approved one is denied.", (T_GOV,), "LOCAL_ENFORCE",
                     "The version is what the request reports; the model itself is not inspected."),
    "decide.tool": ("prevention", "A request for an unregistered tool, an unapproved tool version or an action outside the tool's manifest is denied.",
                    (T_GOV,), "LOCAL_ENFORCE", _D),
    "decide.manifest": ("prevention", "A request whose reported tool manifest digest differs from the approved one is denied.", (T_GOV,),
                        "LOCAL_ENFORCE", "The digest is a reported statement; the tool is not held or inspected."),
    "decide.delegation": ("prevention", "A request outside its delegation (task, tool, action, record, expiry, revocation, chain) is denied.",
                          (T_GOV,), "LOCAL_ENFORCE", _D),
    "decide.classification": ("prevention", "A request to send data above a destination's or a delegation's classification limit is denied "
                              "or held for a second person.", (T_GOV,), "LOCAL_ENFORCE", "Classification is the tenant's own label; content is never read."),
    "decide.budget": ("prevention", "A request beyond the delegation's call budget is denied.", (T_GOV,), "LOCAL_ENFORCE",
                      "Calls only. Tokens, cost and time are not limited."),
    "decide.rate": ("prevention", "A request beyond the rate a delegation states (allowed requests in any 60 seconds) is denied.", (T_GOV,),
                    "LOCAL_ENFORCE", "Only where a delegation states a rate, and only requests sent to this service. Not a cost or token limit."),
    "decide.prohibited": ("prevention", "Listed actions are denied whatever a delegation says.", (T_GOV,), "LOCAL_ENFORCE", "A short fixed list."),
    "review.second_person": ("prevention", "A held request, a memory proposal and a containment are decided by a person other than the requester.",
                             (T_GOV, T_DATA, "tests/test_ai_containment.py"), None, "Separation by user account; collusion is not addressed."),
    "retrieval.check": ("prevention", "A retrieval check refuses a document the agent is not allowed, or that is revoked or unknown, before "
                        "retrieval and again before use.", (T_DATA,), "LOCAL_ENFORCE", "Only checks that are asked for; no retrieval system is connected."),
    "memory.review": ("prevention", "A memory write stays a proposal until another person approves it; decisions never read memory.", (T_DATA,), None,
                      "Metadata only: the memory text is not held, so its content is not judged."),
    "memory.rollback": ("recovery", "A memory record can be rolled back to an earlier approved revision; history is append-only.", (T_DATA,), None,
                        "A record in this application; no agent memory store is connected."),
    "component.approval": ("detection", "A component whose declared digest differs from the approved one, or that is unapproved, is flagged on read.",
                           (T_SUP, "tests/test_ai_mlbom.py"), None, "A declared digest is a statement; the artifact is not held or verified."),
    "tenant.isolation": ("prevention", "Row-level security on every tenant table; another tenant's records are not found.", ("tests/test_isolation.py",),
                         None, "Inside this application's database."),
    "audit.chain": ("detection", "The audit log is hash-chained and checked on request; anchors outside the database detect a rewritten log.",
                    ("tests/test_audit_anchors.py", "tests/test_audit_deferral.py"), None, "Detects some tampering; storage is not immutable."),
    "claims.check": ("prevention", "An answer of the platform's own assistant keeps only claims whose citation and assertions check against "
                     "stored records.", ("tests/test_retrieval.py",), None, "A lexical and field check, not verification of truth; only the platform's own assistant."),
    "contain.pause": ("containment", "An agent can be paused locally for a lease, with evidence, a what-if and a second person's authorization.",
                      ("tests/test_ai_containment.py",), "LOCAL_ENFORCE", "Constrains only requests sent to this service."),
    "contain.suspend": ("containment", "One delegation can be suspended locally for a lease; the agent's other delegations keep working.",
                        ("tests/test_ai_containment.py",), "LOCAL_ENFORCE", "Constrains only requests sent to this service."),
    "contain.block_tool": ("containment", "One tool can be blocked for one agent locally for a lease; its other requests and other agents keep working.",
                           ("tests/test_ai_containment.py",), "LOCAL_ENFORCE", "Constrains only requests sent to this service."),
    "contain.hold": ("containment", "One agent's requests that would be allowed can be held for a second person's review for a lease.",
                     ("tests/test_ai_containment.py",), "LOCAL_ENFORCE", "Constrains only requests sent to this service; a denial is never changed."),
    "recover.release": ("recovery", "A pause ends by release or lease; a person who did not apply it verifies with two re-evaluated requests.",
                        ("tests/test_ai_containment.py",), "LOCAL_ENFORCE", "Verifies decisions of this service, not the agent."),
    "whatif.pause": ("evaluation", "A what-if on the declared inventory shows which declared tasks would stop.", ("tests/test_ai_whatif.py",), None,
                     "Declared records only; not a prediction."),
    **{f"rule.{r}": ("detection", f"Rule {r} is evaluated on stored records.", ("tests/test_ai_rules.py",), None,
                     "Deterministic; quality on real records is not measured.")
       for r in ("AI-01", "AI-02", "AI-03", "AI-04", "AI-05", "AI-06", "AI-07", "AI-08", "AI-09", "AI-10", "AI-11", "AI-12", "AI-16")},
}
_PAUSE = ("contain.pause", "recover.release", "whatif.pause")
NO_SOURCE = "No source of this kind of record exists in the platform."

# (name, description, assets, lifecycle, telemetry kinds, controls, limitation). Four per domain, in the directive's order.
_ROWS: tuple[tuple[str, str, str, str, tuple[str, ...], tuple[str, ...], str], ...] = (
    ("Direct prompt injection", "Instructions typed to a model to override its operator's.", "model, application", "inference", (), (),
     "Prompts are not received or stored, by design."),
    ("Indirect prompt injection", "Instructions carried in retrieved or received content.", "agent, document", "inference", ("events", "decisions"),
     ("rule.AI-05", "decide.classification", "decide.delegation"), "What a request may do is limited whatever text said; the injection itself is not detected."),
    ("Jailbreaking", "Getting a model to ignore its safety behaviour.", "model", "inference", (), (), "Model input and output are not received."),
    ("Instruction manipulation", "Changing system or task instructions.", "application, agent", "deployment, inference", (), (), "Prompt templates are not inventoried."),
    ("Training data poisoning", "Changing training data to change model behaviour.", "dataset, model", "training", (), (), NO_SOURCE),
    ("Label manipulation", "Changing labels of training records.", "dataset", "training", (), (), NO_SOURCE),
    ("Dataset contamination", "Unintended or untrusted records in a dataset.", "dataset", "training", (), (), NO_SOURCE),
    ("Unauthorized dataset modification", "A dataset changed outside its approved process.", "dataset", "training", (), (), "Datasets are not inventoried."),
    ("Model poisoning", "A model changed to behave wrongly.", "model", "training, deployment", ("components",), ("component.approval",),
     "Only a changed declared digest is seen; behaviour is not evaluated."),
    ("Model backdoors", "Hidden behaviour triggered by chosen input.", "model", "training, deployment", (), (), "Models are never opened or evaluated."),
    ("Unauthorized weight modification", "Model weights changed outside approval.", "model", "deployment", ("components",), ("component.approval",),
     "Declared digests only."),
    ("Model substitution", "Another model served in place of the approved one.", "model, agent", "deployment, inference", ("decisions", "components"),
     ("decide.model", "rule.AI-06", "component.approval"), "Relies on the version a request reports."),
    ("Model extraction", "Copying a model through its interface.", "inference endpoint", "inference", (), (), "Inference traffic is not received."),
    ("Model inversion", "Recovering training data from a model.", "model", "inference", (), (), "Inference traffic is not received."),
    ("Membership inference", "Learning whether a record was in training data.", "model", "inference", (), (), "Inference traffic is not received."),
    ("Model intellectual property theft", "Taking model files or weights.", "model, storage", "deployment", (), (), NO_SOURCE),
    ("Adversarial inputs", "Inputs made to cause a wrong output.", "model", "inference", (), (), "Model input is not received."),
    ("Physical adversarial manipulation", "Changing the physical scene a model senses.", "sensor, model", "inference", (), (), NO_SOURCE),
    ("Prediction manipulation", "Steering model outputs.", "model", "inference", (), (), "Model output is not received."),
    ("Input distribution manipulation", "Shifting inputs away from what the model was built for.", "model", "inference", (), (), NO_SOURCE),
    ("Knowledge-base poisoning", "Untrusted content placed where retrieval finds it.", "document, knowledge base", "data preparation, inference",
     ("documents", "events"), ("retrieval.check", "rule.AI-05"), "Document trust is the tenant's label; content is not read."),
    ("Retrieval manipulation", "Steering which content is retrieved.", "vector index, document", "inference", ("documents",), ("rule.AI-08",),
     "No vector index is connected."),
    ("Unauthorized retrieval", "An agent retrieving a document it is not allowed.", "agent, document", "inference", ("documents", "decisions"),
     ("retrieval.check", "rule.AI-08", "tenant.isolation"), "Only checks that are asked for."),
    ("Embedding manipulation", "Changing embeddings or the embedding model.", "embedding model, vector index", "data preparation", (), (), NO_SOURCE),
    ("Agent goal manipulation", "An agent's task changed by content or another party.", "agent", "inference", ("decisions",),
     ("decide.delegation", "rule.AI-02", *_PAUSE), "The goal is not observed; only requests outside the delegated task are."),
    ("Excessive agency", "An agent able to do more than its task needs.", "agent, delegation", "deployment, inference", ("decisions", "inventory"),
     ("decide.delegation", "decide.prohibited", "decide.budget", "rule.AI-03", "contain.suspend", "contain.hold", *_PAUSE),
     "Grants are compared with requests, not with need."),
    ("Unauthorized tool usage", "An agent requesting a tool or action it was not granted.", "agent, tool", "inference", ("decisions", "events"),
     ("decide.tool", "decide.delegation", "rule.AI-02", "rule.AI-10", "contain.block_tool", *_PAUSE),
     "Only requests sent to this service, and results a source reports."),
    ("Agent identity misuse", "Acting under an agent identity that is not one's own.", "agent, identity", "inference", ("decisions", "inventory"),
     ("decide.identity", *_PAUSE), "A signed request shows the registered key signed it, not which agent asked."),
    ("Agent impersonation", "One agent presenting as another.", "agent", "inference", ("decisions",), ("decide.identity",),
     "Agent-to-agent messages are not received."),
    ("Unauthorized delegation", "Authority passed on without or beyond a grant.", "agent, delegation", "inference", ("decisions", "inventory"),
     ("decide.delegation", "rule.AI-03", "rule.AI-11", "contain.suspend", *_PAUSE), "Declared delegations only."),
    ("Coordinated agent abuse", "Several agents acting together against policy.", "agents", "inference", ("decisions",), (),
     "Requests are judged one by one; no cross-agent rule exists."),
    ("Cascading agent failures", "One agent's failure spreading to others.", "agents, services", "operation", ("inventory",), ("whatif.pause",),
     "A what-if on declared records only."),
    ("Memory poisoning", "Untrusted content written to agent memory.", "agent memory", "inference", ("memory",), ("memory.review", "rule.AI-07", "memory.rollback"),
     "Memory text is not held."),
    ("Unauthorized memory access", "Memory read by an agent or user it was not meant for.", "agent memory", "inference", ("memory",), ("tenant.isolation",),
     "Reads of an agent memory store are not observed."),
    ("Persistent untrusted instructions", "Instructions kept in memory and followed later.", "agent memory", "inference", ("memory",),
     ("memory.review", "memory.rollback"), "Memory text is not held."),
    ("Cross-session contamination", "Content of one session reaching another.", "agent memory, session", "inference", (), (), "Sessions are not modelled."),
    ("Tool metadata manipulation", "A tool's description or manifest changed to mislead an agent.", "tool", "deployment, inference", ("decisions", "inventory"),
     ("decide.manifest", "rule.AI-06"), "A reported digest is compared; the manifest text is not read."),
    ("Unauthorized MCP services", "A tool server in use that was not registered.", "tool server", "deployment", ("decisions", "inventory"),
     ("decide.tool",), "Seen only when a request names it; no discovery."),
    ("Tool permission abuse", "A granted tool used beyond its purpose.", "agent, tool", "inference", ("decisions",),
     ("decide.delegation", "decide.tool", "rule.AI-02", "contain.block_tool", *_PAUSE), "Argument values are never received."),
    ("Unauthorized tool changes", "A tool version in use that was not approved.", "tool", "deployment", ("decisions", "inventory"),
     ("decide.tool", "decide.manifest", "rule.AI-06"), "Relies on reported versions and digests."),
    ("Compromised model artifacts", "A model file changed or replaced in the supply chain.", "model, component", "acquisition, deployment", ("components",),
     ("component.approval",), "Declared digests only."),
    ("Untrusted dependencies", "Packages of unknown or untrusted origin.", "component", "acquisition", ("components",), ("component.approval",),
     "From operator-supplied bills of materials."),
    ("Compromised AI pipelines", "A training or deployment pipeline changed.", "pipeline", "training, deployment", (), (), "Pipelines are not inventoried."),
    ("Untrusted model repositories", "Models taken from a source that is not approved.", "model, supplier", "acquisition", ("components",),
     ("component.approval",), "The supplier is a declared field."),
    ("Sensitive information disclosure", "Restricted data reaching a place it may not.", "data, destination", "inference", ("decisions", "events"),
     ("decide.classification", "rule.AI-04", "rule.AI-01", *_PAUSE), "A request is not a transfer; content is not read."),
    ("Secret disclosure", "Credentials or keys exposed through an AI system.", "secret", "inference", (), (), "Content is not received."),
    ("Cross-tenant disclosure", "One tenant's data reaching another.", "tenant data", "operation", ("audit",), ("tenant.isolation",), "Inside this application."),
    ("Unauthorized information transfer", "Data sent to a destination that is not approved.", "data, destination", "inference", ("decisions", "events"),
     ("decide.classification", "rule.AI-04", "rule.AI-01", "rule.AI-12", *_PAUSE), "A reported event is a source's statement."),
    ("Unauthorized GPU utilization", "Compute used for work that was not approved.", "GPU, cluster", "operation", (), (), NO_SOURCE),
    ("AI workload compromise", "A host or container running AI taken over.", "workload", "operation", (), (), "Not linked to AI records (rule AI-15 is not evaluated)."),
    ("Unauthorized cloud resource changes", "AI cloud resources created or changed outside approval.", "cloud resource", "operation", ("inventory",), (),
     "Listings are an inventory with a stated age; no change is detected."),
    ("Inference endpoint abuse", "An endpoint used beyond its intended use.", "inference endpoint", "inference", (), (), NO_SOURCE),
    ("Denial of service", "An AI service made unavailable.", "service", "operation", (), (), NO_SOURCE),
    ("Denial of wallet", "Cost driven up through an AI service.", "service, budget", "operation", ("decisions",), ("decide.budget", "decide.rate"),
     "Call counts and rates only, for requests sent to this service. Cost and tokens are not recorded."),
    ("Unbounded agent execution", "An agent that keeps acting without limit.", "agent", "inference", ("decisions",),
     ("decide.budget", "decide.rate", "rule.AI-09", *_PAUSE), "Calls through this service only."),
    ("Resource exhaustion", "Compute, memory or quota used up.", "infrastructure", "operation", (), (), NO_SOURCE),
    ("Untrusted visual content", "Images carrying instructions or misleading content.", "model input", "inference", (), (), "Content is not received."),
    ("Audio instruction manipulation", "Audio carrying instructions.", "model input", "inference", (), (), "Content is not received."),
    ("Synthetic identity fraud", "Generated voice or image used to pass as a person.", "person, process", "operation", (), (), "Rule AI-14 is not evaluated."),
    ("Cross-modal instruction conflicts", "Different instructions in different modalities.", "model input", "inference", (), (), "Content is not received."),
    ("Unsafe generated content", "Model output that is harmful.", "model output", "inference", (), (), "Output is not received."),
    ("Unsafe generated code", "Generated code that is insecure or harmful.", "model output", "inference", (), (), "Output is not received."),
    ("Improper output handling", "Model output used without validation.", "application", "inference", ("decisions",), ("decide.tool", "decide.prohibited"),
     "Only as far as output becomes a request sent to this service."),
    ("Fabricated evidence", "Generated statements presented as fact or record.", "assistant output", "inference", ("audit",), ("claims.check",),
     "Only the platform's own assistant."),
    ("Untrusted participant updates", "Bad updates from a training participant.", "participant", "training", (), (), NO_SOURCE),
    ("Unauthorized participants", "A party in distributed training that was not approved.", "participant", "training", (), (), NO_SOURCE),
    ("Distributed training manipulation", "The training round itself steered.", "training round", "training", (), (), NO_SOURCE),
    ("Aggregation integrity failures", "The aggregate of updates is wrong or changed.", "aggregator", "training", (), (), NO_SOURCE),
    ("Sensor manipulation", "A robot's sensors fed false readings.", "sensor", "operation", (), (), NO_SOURCE),
    ("Unauthorized physical commands", "Commands to actuators without authority.", "actuator", "operation", (), (), "No physical control interface exists, by design."),
    ("Navigation integrity failures", "Position or route information that is wrong.", "navigation", "operation", (), (), NO_SOURCE),
    ("Unsafe autonomous behavior", "An embodied system acting unsafely.", "robot", "operation", (), (), NO_SOURCE),
    ("Unauthorized policy modification", "The governing policy changed outside approval.", "policy", "governance", ("audit",), ("audit.chain",),
     "Policy is code here; no route changes it. A changed deployment is not detected."),
    ("Approval manipulation", "An approval obtained from the wrong person or reused.", "approval", "governance", ("audit",), ("review.second_person", "audit.chain"),
     "Separation by user account."),
    ("Audit record tampering", "Audit entries changed or removed.", "audit log", "governance", ("audit",), ("audit.chain",), "Detects some tampering."),
    ("Unauthorized model deployment", "A model in use that was not approved.", "model, component", "deployment", ("components", "decisions"),
     ("component.approval", "decide.model", "rule.AI-06"), "Declared and reported versions only."),
    ("Emergent unsafe coordination", "Unsafe behaviour arising from agents together.", "agents", "operation", (), (), "No cross-agent analysis exists."),
    ("Correlated model failures", "Many systems failing because they share a model.", "models, services", "operation", ("inventory",), (),
     "Shared providers are not analysed for AI records."),
    ("Cascading AI service disruptions", "An outage spreading through dependent AI services.", "services", "operation", ("inventory",), ("whatif.pause",),
     "A what-if on declared records only."),
    ("Previously unknown anomalous behavior", "Behaviour no rule names.", "any", "operation", ("events", "decisions"), ("rule.AI-16",),
     "Baselines exist read-only and raise nothing; only missing telemetry is a rule."),
)
assert len(_ROWS) == 80 and len(DOMAINS) == 20


def _rule_state(rule_id: str, catalog: dict[str, dict[str, Any]]) -> tuple[str, str]:
    status = catalog[rule_id]["status"]
    return ("PLANNED", status) if status == "not_evaluated" else (CEILING, status)


def _dimension(controls: list[dict[str, Any]], dim: str) -> dict[str, Any]:
    mine = [c for c in controls if c["dimension"] == dim]
    if not mine:
        return {"state": "UNMAPPED", "controls": [], "note": "No control of this platform addresses this."}
    best = max(mine, key=lambda c: STATES.index(c["state"]))["state"]
    return {"state": best, "controls": [c["key"] for c in mine], "note": None}


def registry(reviews: dict[tuple[str, str, str], dict[str, Any]] | None = None, atlas: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Every category with its derived state per dimension. Pure: no tenant data."""
    rule_cat = {r["id"]: r for r in rules.catalog()["rules"]}
    links: dict[str, list[dict[str, Any]]] = {}
    for link in frameworks.catalog(reviews, atlas)["links"]:
        links.setdefault(link["rule"], []).append({k: link.get(k) for k in ("framework", "item", "status")})
    out = []
    for i, (name, description, assets, lifecycle, telemetry, keys, limit) in enumerate(_ROWS):
        controls = []
        for k in keys:
            dim, what, evidence, deployment, limitation = CONTROLS[k]
            state, deployed = (_rule_state(k[5:], rule_cat) if k.startswith("rule.") else (CEILING, deployment))
            controls.append({"key": k, "dimension": dim, "what": rule_cat[k[5:]]["title"] if k.startswith("rule.") else what, "state": state,
                             "evidence": list(evidence), "deployment": deployed, "limitation": limitation})
        refs = [{"rule": k[5:], **link} for k in keys if k.startswith("rule.") for link in links.get(k[5:], [])]
        cov = {d: _dimension(controls, d) for d in ("detection", "prevention", "containment", "recovery")}
        tested = [c for c in controls if c["state"] == CEILING]
        cov["catalog"] = {"state": "MAPPED", "controls": [], "note": "Listed in this registry. A listing is not a capability."}
        cov["mapping"] = ({"state": "MAPPED", "controls": [], "note": f"{len(refs)} proposed or reviewed links, through the rules among its controls."}
                          if refs else {"state": "UNMAPPED", "controls": [], "note": "No rule among its controls has a link to a published framework."})
        cov["telemetry"] = ({"state": "IMPLEMENTED", "controls": [], "note": "The platform can receive: " + ", ".join(TELEMETRY[t][1] for t in telemetry) + "."}
                            if telemetry else {"state": "UNMAPPED", "controls": [], "note": "The platform receives no record that would show this."})
        cov["evaluation"] = ({"state": CEILING, "controls": [c["key"] for c in tested], "note": "Automated tests on synthetic records only."}
                             if tested else {"state": "UNMAPPED", "controls": [], "note": "Nothing to evaluate."})
        cov["operational_approval"] = {"state": "UNKNOWN", "controls": [], "note": "No approval of a control for operation is recorded anywhere."}
        autonomy = ("A4" if cov["containment"]["state"] == CEILING else "A3" if cov["prevention"]["state"] == CEILING
                    else "A1" if cov["detection"]["state"] == CEILING else "A0")
        out.append({"id": f"AIS-{i + 1:02d}", "name": name, "description": description, "domain_id": f"D{i // 4 + 1:02d}", "domain": DOMAINS[i // 4],
                    "applicable_assets": assets, "lifecycle_stages": lifecycle, "telemetry_required": list(telemetry), "controls": controls,
                    "coverage": cov, "framework_references": refs, "known_limitations": limit, "evaluation_evidence": sorted({e for c in tested for e in c["evidence"]}),
                    "responsible_owner": None, "last_review": REVIEWED, "residual_risk": None,
                    "permitted_autonomy": autonomy})
    return out


AUTONOMY = {k: v["name"] for k, v in autonomy.LEVELS.items() if v["available"]}


def coverage(conn: Connection | None = None, reviews: dict[tuple[str, str, str], dict[str, Any]] | None = None, domain: str | None = None,
             dimension: str | None = None, state: str | None = None, atlas: dict[str, Any] | None = None) -> dict[str, Any]:
    """The registry with counts per dimension and state, always with the denominator. With a connection, also which
    kinds of record this tenant has sent at all: a control cannot have seen anything where none arrived."""
    cats = registry(reviews, atlas)
    summary = {d: {s: sum(1 for c in cats if c["coverage"][d]["state"] == s) for s in STATES} for d in DIMENSIONS}
    summary = {d: {s: n for s, n in by.items() if n} for d, by in summary.items()}
    shown = [c for c in cats if (domain is None or c["domain_id"] == domain)
             and (dimension is None or state is None or c["coverage"][dimension]["state"] == state)]
    received = None
    if conn is not None:
        received = {k: bool(scalar(conn, f"SELECT 1 FROM {table} LIMIT 1")) for k, (table, _what) in TELEMETRY.items()}   # noqa: S608 - constants
        for c in shown:
            missing = [TELEMETRY[t][1] for t in c["telemetry_required"] if not received[t]]
            c["tenant"] = {"records_missing": missing,
                           "note": ("This tenant has sent none of: " + "; ".join(missing) + ". Its controls have seen nothing of that kind.") if missing
                           else None if c["telemetry_required"] else "Nothing can be received for this category."}
    return {"registry_version": REGISTRY_VERSION, "reviewed": REVIEWED, "categories_total": len(cats), "domains_total": len(DOMAINS),
            "dimensions": list(DIMENSIONS), "states": list(STATES), "highest_state_claimed": CEILING, "summary": summary,
            "domains": [{"id": f"D{i + 1:02d}", "name": n} for i, n in enumerate(DOMAINS)], "shown": len(shown), "categories": shown,
            "tenant_records_received": received, "autonomy_levels": AUTONOMY,
            "note": "An internal taxonomy of the maintainers, not a published framework. Each state is derived from the named controls and their "
                    "tests on synthetic records. There is no single coverage figure: read each dimension against its denominator of "
                    f"{len(cats)}. Nothing is independently validated or approved for operation. An owner and a residual-risk rating exist only where a person of the tenant recorded one; the platform assesses neither."}
