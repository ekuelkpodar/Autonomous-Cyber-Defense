#!/usr/bin/env bash
# Build the image, start the Compose stack, seed the demo, and run the browser test (T17) against
# the running container. Removes the stack and its volumes afterwards unless KEEP=1.
set -euo pipefail
cd "$(dirname "$0")/.."
COMPOSE=${COMPOSE:-docker compose -f infra/docker-compose.yml}
BASE=http://127.0.0.1:8000
export ACIP_RATE_LIMIT_PER_MINUTE=100000   # one browser run makes more requests than the default allows per minute
export ACIP_AI_GATEWAY_MODE=LOCAL_ENFORCE    # the browser test exercises the local demo tool; the stack is removed afterwards
TMP=$(mktemp -d)
finish() {
  code=$?
  [ $code -eq 0 ] || $COMPOSE logs --tail 60 api || true
  [ "${KEEP:-}" = 1 ] || $COMPOSE down -v --remove-orphans >/dev/null 2>&1 || true
  exit $code
}
trap finish EXIT

$COMPOSE up -d --build --wait
$COMPOSE exec -T api python -m alembic upgrade head
$COMPOSE exec -T api python scripts/seed_demo.py

echo "== seeded demo tenant answers through the published port"
TOKEN=$(curl -sf -X POST "$BASE/api/v1/auth/dev-login" -H 'content-type: application/json' \
  -d '{"tenant":"demo-a","email":"analyst@demo-a.example"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
curl -sf "$BASE/api/v1/assets?limit=1" -H "authorization: Bearer $TOKEN" \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["items"], "demo tenant has no assets"; print("   assets visible:", d["items"][0]["external_id"])'

echo "== graph projection can be rebuilt from PostgreSQL inside the container"
$COMPOSE exec -T api python scripts/graph_rebuild.py --tenant demo-a

echo "== browser test against the container"
CFG=$($COMPOSE exec -T api python scripts/e2e_prepare.py | tail -n 1)
EVENTS_IN=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["events"])' "$CFG")
$COMPOSE cp "api:$EVENTS_IN" "$TMP/events.json" >/dev/null
# Fixture paths printed by the container are under /app; the same files are in this checkout.
E2E_CONFIG=$(python3 -c 'import json,sys
cfg = json.loads(sys.argv[1])
for k, v in cfg.items():
    if isinstance(v, str) and v.startswith("/app/"):
        cfg[k] = sys.argv[2] + v[4:]
cfg["events"] = sys.argv[3]
print(json.dumps(cfg))' "$CFG" "$PWD" "$TMP/events.json")
export E2E_CONFIG
E2E_BASE=$BASE node tests/e2e/flow.mjs
