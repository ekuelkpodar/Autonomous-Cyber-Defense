"""Export JSON Schemas for the import / agent / plan contracts and the OpenAPI document."""
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("ACIP_INLINE_WORKER", "false")

from apps.api.main import app  # noqa: E402
from packages.agents.contracts import AgentOutput, AgentRequest, AgentResult  # noqa: E402
from packages.domain import contracts as c  # noqa: E402

OUT = Path(__file__).resolve().parents[1] / "schemas"
MODELS = {"event-1.0": c.EventIn, "inventory-asset": c.AssetIn, "inventory-service": c.ServiceIn,
          "inventory-dependency": c.DependencyIn, "inventory-identity": c.IdentityIn,
          "inventory-component": c.ComponentIn, "plan-create": c.PlanCreate, "plan-review": c.PlanReview,
          "agent-request": AgentRequest, "agent-output": AgentOutput, "agent-result": AgentResult}
for name, model in MODELS.items():
    (OUT / f"{name}.schema.json").write_text(json.dumps(model.model_json_schema(), indent=1, sort_keys=True) + "\n")
(OUT / "openapi.json").write_text(json.dumps(app.openapi(), indent=1, sort_keys=True) + "\n")
print(f"wrote {len(MODELS)} schemas and openapi.json")
