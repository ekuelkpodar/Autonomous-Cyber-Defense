# Developer commands. Two ways to run:
#   Docker Compose (make up / make demo)  - needs Docker. NOT exercised in the authoring environment.
#   Local PostgreSQL (make bootstrap, make migrate, make seed-demo, make api) - the verified path.
PY ?= .venv/bin/python
COMPOSE ?= docker compose -f infra/docker-compose.yml

.PHONY: bootstrap up down migrate seed-demo reset-demo demo demo-ai api worker web-build test test-security test-e2e lint catalog perf perf-ai perf-ai-intake restore-drill hunt-bodies hunt-reads hunt-documents hunt-feeds hunt-anchors check-tenant-references neo4j graph-rebuild nvd-import osv-import licenses sbom image-packages retention demo-test load-test ontology-validate ontology-export

bootstrap:            ## Create venv, install locked Python deps, install and build the web app
	python3 -m venv .venv
	.venv/bin/pip install -q -r requirements.lock
	cd apps/web && npm ci --no-audit --no-fund && npm run build
	@test -f .env || cp .env.example .env

up:                   ## Start PostgreSQL + API (serves the web console) with Docker Compose
	$(COMPOSE) up -d --build --wait

down:
	$(COMPOSE) down

migrate:              ## Apply migrations as the owner role (ACIP_DATABASE_ADMIN_URL)
	$(PY) -m alembic upgrade head

seed-demo:            ## Seed two isolated synthetic demo tenants (idempotent)
	$(PY) scripts/seed_demo.py

reset-demo:           ## Delete and re-seed ONLY the demo tenants; other tenants are untouched
	$(PY) scripts/seed_demo.py --reset

demo-ai:              ## Seed the synthetic freight-agent scenario into tenants freight-a and freight-b (adds only)
	ACIP_AI_GATEWAY_MODE=$${ACIP_AI_GATEWAY_MODE:-LOCAL_ENFORCE} $(PY) scripts/seed_ai_demo.py

demo:                 ## Compose: start, migrate, seed. Then open http://localhost:8000
	$(COMPOSE) up -d --build --wait
	$(COMPOSE) exec api python -m alembic upgrade head
	$(COMPOSE) exec api python scripts/seed_demo.py
	@echo "Open http://localhost:8000 and sign in as analyst@demo-a.example (tenant demo-a)"

api:                  ## Run the API locally on 127.0.0.1:8000 (serves apps/web/dist if built)
	$(PY) -m uvicorn apps.api.main:app --host 127.0.0.1 --port 8000

worker:               ## Run a standalone outbox worker (only needed when ACIP_INLINE_WORKER=false)
	$(PY) -m workers.outbox

web-build:
	cd apps/web && npm run build

test:                 ## Unit, contract, integration and security tests (needs the acip_test database)
	$(PY) -m pytest

test-security:        ## Tenant isolation, policy, approval-integrity and privacy regression tests
	$(PY) -m pytest -m security

test-e2e:             ## Browser workflow (T17). Needs Playwright + Chromium and a built web app
	./scripts/e2e.sh

lint:                 ## Python lint + web typecheck
	.venv/bin/ruff check .
	cd apps/web && npm run typecheck

catalog:              ## Regenerate catalog/*.json and docs/capability-matrix.md from the spec + status file
	$(PY) scripts/build_catalog.py

perf-ai:              ## AI authorization latency. Point ACIP_DATABASE_URL / ACIP_DATABASE_ADMIN_URL at a SCRATCH database
	$(PY) scripts/ai_perf.py --out var/ai_perf.json

perf-ai-intake:       ## AI event intake, signed against unsigned. Point the database URLs at a SCRATCH database
	$(PY) scripts/ai_intake_perf.py --out var/ai_intake_perf.json

perf:                 ## Performance baseline. Point ACIP_DATABASE_URL / ACIP_DATABASE_ADMIN_URL at a SCRATCH database
	$(PY) scripts/perf_baseline.py --out var/perf.json

restore-drill:        ## Backup -> restore into a scratch database -> verify. Needs ACIP_BACKUP_DATABASE_URL
	$(PY) scripts/restore_drill.py

hunt-bodies:          ## Draw 20,000 request bodies at random against every write route (a hunt for server errors, not a check)
	ACIP_BODY_EXAMPLES=20000 $(PY) -m pytest tests/test_body_properties.py -p no:cacheprovider -q

hunt-reads:           ## The same for reads: 20,000 GETs with drawn path ids and query parameters
	ACIP_READ_EXAMPLES=20000 $(PY) -m pytest tests/test_read_properties.py -p no:cacheprovider -q

hunt-documents:       ## The same for importers: 20,000 damaged copies of the bundled synthetic documents
	ACIP_DOCUMENT_EXAMPLES=20000 $(PY) -m pytest tests/test_document_properties.py -p no:cacheprovider -q

hunt-feeds:           ## The same for the reference readers (KEV, NVD, EPSS, ATT&CK, D3FEND, OSV, framework file)
	ACIP_FEED_EXAMPLES=20000 $(PY) -m pytest tests/test_feed_properties.py -p no:cacheprovider -q

hunt-anchors:         ## The same for a changed anchor file (few distinct cases exist; the run ends when they are used up)
	ACIP_ANCHOR_EXAMPLES=6000 $(PY) -m pytest tests/test_anchor_properties.py -p no:cacheprovider -q

check-tenant-references: ## Read-only: rows of one tenant that reference another tenant's row. Needs ACIP_BACKUP_DATABASE_URL
	$(PY) scripts/check_tenant_references.py

neo4j:                ## Start a local Neo4j (graph projection store) in Docker for development and tests
	docker run -d --name acip-neo4j -p 127.0.0.1:7687:7687 -e NEO4J_AUTH=neo4j/acip_neo4j_dev neo4j:5.26-community@sha256:0bf0ec1c55ca60ea3841fe33615921909b3dd355cd77c1f37ef121fb7192cc88

graph-rebuild:        ## Drop and rebuild every tenant's Neo4j projection from PostgreSQL
	$(PY) scripts/graph_rebuild.py

nvd-import:           ## Load NVD CVE files from disk: make nvd-import FILES="/data/nvd" (add ARGS=--rematch)
	$(PY) scripts/nvd_import.py $(FILES) $(ARGS)

osv-import:           ## Load OSV-schema advisory files from disk: make osv-import FILES="/data/osv" (add ARGS=--rematch)
	$(PY) scripts/osv_import.py $(FILES) $(ARGS)

licenses:             ## Fail on a denied or undeclared dependency licence (both lockfiles)
	$(PY) scripts/check_licenses.py

sbom:                 ## Write sbom.cdx.json (CycloneDX 1.5) from the two lockfiles and the pinned base images
	$(PY) scripts/build_sbom.py

image-packages:       ## OS packages of a built image, for the SBOM: make -s image-packages IMAGE=acip:ci > os-packages.tsv
	@./scripts/image_packages.sh $(IMAGE)

retention:            ## Report what each tenant's retention periods would delete; add ARGS=--apply to delete it
	$(PY) scripts/retention.py $(ARGS)

load-test:            ## Concurrent load test over HTTP against the SCRATCH database from `make perf`
	$(PY) scripts/load_test.py --levels 1,8,32 --seconds 20 --out var/load.json

demo-test:            ## Build the image, start Compose, seed, run the browser test against the container, tear down
	./scripts/compose_e2e.sh

ontology-validate:    ## Check the ontology files, SHACL shapes, examples and competency questions (no database needed)
	$(PY) scripts/rdf_export.py --ontology

ontology-export:      ## One tenant's records as RDF: make ontology-export TENANT=demo-a (add ARGS="--format json-ld -o out.jsonld" or ARGS=--validate)
	$(PY) scripts/rdf_export.py --tenant $(TENANT) $(ARGS)
