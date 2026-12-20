#!/usr/bin/env bash
# T17 browser test. Starts the API (serving the built web app) against the TEST database.
set -euo pipefail
cd "$(dirname "$0")/.."
PY=${PY:-.venv/bin/python}
# LOCAL_ENFORCE reaches only the in-process demo tool (one row in this database); see docs/ai-governance.md.
export ACIP_AI_GATEWAY_MODE=LOCAL_ENFORCE
export ACIP_ENV=test ACIP_INLINE_WORKER=true ACIP_RATE_LIMIT_PER_MINUTE=100000
export ACIP_DATABASE_URL=${ACIP_TEST_DATABASE_URL:-postgresql+psycopg://acip_app:acip_app_dev@localhost:5432/acip_test}
export ACIP_DATABASE_ADMIN_URL=${ACIP_TEST_DATABASE_ADMIN_URL:-postgresql+psycopg://acip_owner:acip_owner_dev@localhost:5432/acip_test}
export ACIP_ARTIFACTS_DIR=$(mktemp -d)
export ACIP_NEO4J_URI=${ACIP_TEST_NEO4J_URI:-bolt://localhost:7687}
[ -d apps/web/dist ] || (cd apps/web && npm run build)
$PY -m alembic upgrade head
export E2E_CONFIG=$($PY scripts/e2e_prepare.py)
$PY -m uvicorn apps.api.main:app --host 127.0.0.1 --port 8765 --log-level warning &
PID=$!
trap 'kill $PID 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do curl -sf http://127.0.0.1:8765/api/v1/health/ready >/dev/null && break; sleep 0.2; done
node tests/e2e/flow.mjs
