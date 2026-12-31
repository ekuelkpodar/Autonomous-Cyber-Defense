"""Tenant inventory and event ingestion. Tenant scope always comes from the authenticated
connection (RLS), never from the payload. Invalid records are quarantined, not discarded."""
from typing import Any

from pydantic import ValidationError
from sqlalchemy import Connection

from packages.connectors.sbom import _conflict as hash_conflict
from packages.connectors.sbom import parse_sbom
from packages.core import storable, telemetry
from packages.core.audit import audit
from packages.core.db import execute, execute_many, jdump, one, rows, scalar
from packages.core.hashing import sha256_json
from packages.core.outbox import enqueue, enqueue_for_assets, enqueue_projection
from packages.detection.matching import (
    ALIAS_CONFIDENCE_CAP,
    MATCHER_VERSION,
    advisory_products,
    alias_for,
    component_keys,
    match_component,
)
from packages.domain.contracts import AssetIn, ComponentIn, DependencyIn, EventIn, IdentityIn, ServiceIn


def _reason(e: ValidationError) -> str:
    # Field paths and messages only: never echo submitted values back.
    return "; ".join(f"{'.'.join(str(p) for p in err['loc'])}: {err['msg']}" for err in e.errors()[:5])


def _quarantine(conn: Connection, tenant_id: str, kind: str, reason: str, raw: Any, job_id: str) -> bool:
    h = sha256_json(raw)
    if scalar(conn, "SELECT 1 FROM quarantine WHERE kind = :k AND raw_sha256 = :h AND NOT resolved", k=kind, h=h):
        return False
    execute(conn, """INSERT INTO quarantine (tenant_id, kind, reason, raw, raw_sha256, import_job_id)
                     VALUES (:t, :k, :r, CAST(:raw AS jsonb), :h, :j)""",
            t=tenant_id, k=kind, r=storable.text(reason[:1000]), raw=jdump(storable.scrub(raw)), h=h, j=job_id)
    return True


def _start_job(conn: Connection, tenant_id: str, kind: str, actor_id: str | None, total: int) -> str:
    return str(scalar(conn, """INSERT INTO import_jobs (tenant_id, kind, status, actor_id, total)
                               VALUES (:t, :k, 'running', :a, :n) RETURNING id""",
                      t=tenant_id, k=kind, a=actor_id, n=total))


def _finish_job(conn: Connection, job_id: str, accepted: int, duplicates: int, quarantined: int,
                detail: dict[str, Any]) -> dict[str, Any]:
    job = one(conn, """UPDATE import_jobs SET status = 'completed', accepted = :a, duplicates = :d,
                          quarantined = :q, detail = CAST(:detail AS jsonb), finished_at = now(),
                          updated_at = now(), version = version + 1
                        WHERE id = :id RETURNING *""",
              id=job_id, a=accepted, d=duplicates, q=quarantined, detail=jdump(detail)) or {}
    for outcome, n in (("accepted", accepted), ("duplicate", duplicates), ("quarantined", quarantined)):
        telemetry.count("acip.import.records", n, kind=job.get("kind"), outcome=outcome)
    return job


def _canonical_records(conn: Connection, advisories: list[dict[str, Any]]) -> dict[Any, Any]:
    """advisory id -> id of the record that stands for the same vulnerability, for advisories that
    list one as an alias. Only a record of the same namespace that another source holds counts
    (never one OSV record for another), and a CVE id is preferred when several qualify."""
    wanted = sorted({a for adv in advisories for a in adv["aliases"] or []})
    if not wanted:
        return {}
    held = {r["external_id"]: r for r in rows(conn, """
        SELECT v.id, v.external_id, v.namespace FROM vulnerabilities v
        LEFT JOIN reference_datasets d ON d.id = v.dataset_id
        WHERE v.external_id = ANY(:ids) AND coalesce(d.source_id, '') <> 'osv'""", ids=wanted)}
    out: dict[Any, Any] = {}
    for adv in advisories:
        options = [held[a] for a in adv["aliases"] or [] if a in held and held[a]["namespace"] == adv["namespace"]
                   and held[a]["id"] != adv["id"]]
        if options:
            out[adv["id"]] = min(options, key=lambda r: (not r["external_id"].startswith("CVE-"), r["external_id"]))["id"]
    return out


def match_findings(conn: Connection, tenant_id: str, asset_ids: list[str] | None = None) -> dict[str, int]:
    """(Re)match tenant components against advisories that declare affected products.

    With ``asset_ids`` only those assets' components are matched and only their findings can be
    closed, so the work follows the size of the change. Without it the whole tenant is matched,
    which is what a change to reference data or aliases needs. Counts cover what was matched.

    Only advisories naming a product the tenant actually has are read (through the
    ``vulnerability_products`` index), so the cost follows the tenant's inventory, not the size of
    the reference data. Tenant aliases are applied first; a match that relied on one says so.

    When an advisory lists, as an alias, a record that another source holds for the same
    vulnerability (an OSV advisory naming its CVE), the finding is recorded against that record, so
    one vulnerability on one component is one finding, and it carries the best of the matches."""
    aliases = rows(conn, "SELECT id, match_vendor, match_product, cpe_vendor, cpe_product FROM product_aliases")
    components = []
    scope = None if asset_ids is None else sorted({str(a) for a in asset_ids})
    in_scope = "" if scope is None else " AND asset_id = ANY(CAST(:ids AS uuid[]))"
    for comp in rows(conn, "SELECT * FROM software_components WHERE removed_at IS NULL" + in_scope, ids=scope):
        alias = alias_for(comp, aliases)
        if alias:
            comp = {**comp, "vendor": alias["cpe_vendor"], "product": alias["cpe_product"]}
        components.append((comp, alias))
    keys = sorted({k for comp, _ in components for k in component_keys(comp)})
    advisories = rows(conn, """SELECT v.id, v.external_id, v.affected, v.namespace, v.aliases FROM vulnerabilities v
                               WHERE v.id IN (SELECT vulnerability_id FROM vulnerability_products
                                              WHERE product = ANY(:keys))""", keys=keys) if keys else []
    # Index advisories by declared product so each component is only compared with plausible ones.
    by_product: dict[str, list[dict[str, Any]]] = {}
    for adv in advisories:
        for product in advisory_products(adv):
            by_product.setdefault(product, []).append(adv)
    canonical = _canonical_records(conn, advisories)
    canonical_name = {adv["id"]: adv["external_id"] for adv in advisories}
    counts = {"open": 0, "candidate": 0, "resolved": 0}
    matched: set[tuple[Any, Any]] = set()
    for comp, alias in components:
        seen: set[Any] = set()
        best: dict[Any, tuple[dict[str, Any], dict[str, Any], set[str], str | None]] = {}
        for adv in (a for key in sorted(component_keys(comp)) for a in by_product.get(key, [])):
            if adv["id"] in seen:
                continue
            seen.add(adv["id"])
            m = match_component(comp, adv)
            if not m:
                continue
            prov = {"matcher_version": MATCHER_VERSION, "advisory": adv["external_id"]}
            if alias and m["match_basis"].startswith("vendor_product"):
                # The identity rests on a person's statement, not on the inventory record itself.
                m = {**m, "match_basis": f"alias, {m['match_basis']}", "confidence": min(m["confidence"], ALIAS_CONFIDENCE_CAP)}
                prov["alias_id"] = str(alias["id"])
            target = canonical.get(adv["id"], adv["id"])
            have = best.get(target)
            via = (have[2] if have else set()) | {adv["external_id"]}
            # Confirmed beats candidate, then confidence; on a tie the record's own match is the one shown.
            rank = (m["status"] == "open", m["confidence"], adv["id"] == target)
            if have is None or rank > (have[0]["status"] == "open", have[0]["confidence"], have[1]["advisory"] == have[3]):
                best[target] = (m, prov, via, canonical_name.get(target))
            else:
                best[target] = (have[0], have[1], via, have[3])
        for target, (m, prov, via, _own) in best.items():
            if len(via) > 1:
                prov["also_matched"] = sorted(via - {prov["advisory"]})
            counts[m["status"]] += 1
            matched.add((comp["id"], target))
            execute(conn, """
              INSERT INTO vulnerability_findings (tenant_id, asset_id, component_id, vulnerability_id,
                 match_basis, confidence, status, provenance)
              VALUES (:t, :a, :c, :v, :mb, :conf, :st, CAST(:prov AS jsonb))
              ON CONFLICT (tenant_id, component_id, vulnerability_id) DO UPDATE SET
                 last_seen = now(), updated_at = now(), match_basis = EXCLUDED.match_basis,
                 confidence = EXCLUDED.confidence,
                 status = CASE WHEN vulnerability_findings.status IN ('resolved','false_positive')
                                    AND NOT jsonb_exists(vulnerability_findings.provenance, 'resolved_by')
                               THEN vulnerability_findings.status ELSE EXCLUDED.status END,
                 provenance = CASE WHEN jsonb_exists(vulnerability_findings.provenance, 'resolved_by')
                                     OR (vulnerability_findings.provenance ->> 'alias_id')
                                        IS DISTINCT FROM (EXCLUDED.provenance ->> 'alias_id')
                                     OR (vulnerability_findings.provenance ->> 'advisory')
                                        IS DISTINCT FROM (EXCLUDED.provenance ->> 'advisory')
                                     OR (vulnerability_findings.provenance -> 'also_matched')
                                        IS DISTINCT FROM (EXCLUDED.provenance -> 'also_matched')
                               THEN EXCLUDED.provenance ELSE vulnerability_findings.provenance END""",
                    t=tenant_id, a=comp["asset_id"], c=comp["id"], v=target, mb=m["match_basis"],
                    conf=m["confidence"], st=m["status"],
                    prov=jdump(prov))
    # A finding the current reference data no longer supports (e.g. the advisory's affected range
    # was corrected) is closed rather than left open. Analyst-set dispositions are kept.
    stale = [f["id"] for f in rows(conn, "SELECT id, component_id, vulnerability_id FROM vulnerability_findings "
                                         "WHERE status IN ('open','candidate')" + in_scope, ids=scope)
             if (f["component_id"], f["vulnerability_id"]) not in matched]
    if stale:
        counts["resolved"] = execute(conn, """UPDATE vulnerability_findings SET status = 'resolved',
              updated_at = now(), provenance = provenance || CAST(:p AS jsonb) WHERE id = ANY(:ids)""",
              ids=stale, p=jdump({"resolved_by": MATCHER_VERSION, "resolved_reason": "no longer matched by reference data"}))
    return counts


IMPORT_BATCH = 1000
_SINGULAR = {"services": "service", "assets": "asset", "dependencies": "dependency", "identities": "identity",
             "components": "component"}


def _parts(items: list[Any]) -> list[list[Any]]:
    return [items[i:i + IMPORT_BATCH] for i in range(0, len(items), IMPORT_BATCH)]


def import_inventory(conn: Connection, tenant_id: str, actor_id: str | None, bundle: dict[str, Any],
                     correlation_id: str | None = None) -> dict[str, Any]:
    label = bundle.get("data_label", "imported")
    source = str(bundle.get("source", "manual-import"))[:200]
    sections = {k: bundle.get(k) or [] for k in ("services", "assets", "dependencies", "identities", "components")}
    total = sum(len(v) for v in sections.values())
    job_id = _start_job(conn, tenant_id, "inventory", actor_id, total)
    prov = jdump({"source": source, "import_job_id": job_id, "parser_version": "inventory-1.0"})
    accepted = quarantined = 0
    touched: set[str] = set()      # assets whose own record or component list changed

    def bad(kind: str, reason: str, raw: Any) -> None:
        nonlocal quarantined
        _quarantine(conn, tenant_id, f"inventory:{kind}", reason, raw, job_id)
        quarantined += 1

    # Ids found or created by this import, by table and external id. The import is one transaction and deletes
    # nothing, so an id seen once stays right.
    known: dict[tuple[str, str], Any] = {}

    def resolve(table: str, exts: Any) -> None:
        """Learn the ids of these external ids in one query. What is not found stays unknown."""
        want = sorted({e for e in exts if (table, e) not in known})
        for part in _parts(want):
            for r in rows(conn, f"SELECT external_id, id FROM {table} WHERE external_id = ANY(:e)", e=part):
                known[(table, r["external_id"])] = r["id"]

    def parsed(kind: str, model: Any) -> list[tuple[Any, Any]]:
        """The section's valid rows with their raw form, in order. Invalid rows are quarantined with their reason."""
        out = []
        for raw in sections[kind]:
            try:
                out.append((model.model_validate(raw), raw))
            except ValidationError as e:
                bad(_SINGULAR[kind], _reason(e), raw)
        return out

    # Each section: validate, resolve the references it needs in one query, then write the rows a batch at a
    # time. The statements are the ones a row-by-row import would run, in the same order.
    services = parsed("services", ServiceIn)
    execute_many(conn, """INSERT INTO business_services (tenant_id, external_id, name, owner, criticality,
                            rto_minutes, rpo_minutes, data_label, provenance)
                          VALUES (:t, :e, :n, :o, :c, :rto, :rpo, :l, CAST(:p AS jsonb))
                          ON CONFLICT (tenant_id, external_id) DO UPDATE SET name = EXCLUDED.name,
                            owner = EXCLUDED.owner, criticality = EXCLUDED.criticality,
                            rto_minutes = EXCLUDED.rto_minutes, rpo_minutes = EXCLUDED.rpo_minutes,
                            updated_at = now(), version = business_services.version + 1""",
                 [dict(t=tenant_id, e=s.external_id, n=s.name, o=s.owner, c=s.criticality, rto=s.rto_minutes,
                       rpo=s.rpo_minutes, l=label, p=prov) for s, _ in services])
    accepted += len(services)

    assets = parsed("assets", AssetIn)
    resolve("business_services", (s for a, _ in assets for s in a.services))
    good = []
    for a, raw in assets:
        missing = [s for s in a.services if ("business_services", s) not in known]
        if missing:
            bad("asset", f"unknown service reference(s): {len(missing)}", raw)
        else:
            good.append(a)
    for part in _parts(good):
        execute_many(conn, """INSERT INTO assets (tenant_id, external_id, name, asset_type, environment,
                    owner, criticality, lifecycle, tags, internet_exposed, safety_class, data_label, provenance)
                  VALUES (:t, :e, :n, :ty, :env, :o, :c, :lc, CAST(:tags AS jsonb), :ie, :sc, :l, CAST(:p AS jsonb))
                  ON CONFLICT (tenant_id, external_id) DO UPDATE SET name = EXCLUDED.name,
                    asset_type = EXCLUDED.asset_type, environment = EXCLUDED.environment, owner = EXCLUDED.owner,
                    criticality = EXCLUDED.criticality, lifecycle = EXCLUDED.lifecycle, tags = EXCLUDED.tags,
                    internet_exposed = EXCLUDED.internet_exposed, safety_class = EXCLUDED.safety_class,
                    updated_at = now(), version = assets.version + 1""",
                     [dict(t=tenant_id, e=a.external_id, n=a.name, ty=a.asset_type, env=a.environment, o=a.owner,
                           c=a.criticality, lc=a.lifecycle, tags=jdump(a.tags), ie=a.internet_exposed,
                           sc=a.safety_class, l=label, p=prov) for a in part])
        resolve("assets", (a.external_id for a in part))
        touched.update(str(known[("assets", a.external_id)]) for a in part)
        execute_many(conn, """INSERT INTO asset_services (tenant_id, asset_id, service_id, provenance)
                              VALUES (:t, :a, :s, CAST(:p AS jsonb)) ON CONFLICT DO NOTHING""",
                     [dict(t=tenant_id, a=known[("assets", a.external_id)], s=known[("business_services", s)], p=prov)
                      for a in part for s in a.services])
    accepted += len(good)

    dependencies = parsed("dependencies", DependencyIn)
    resolve("business_services", (x for d, _ in dependencies for x in (d.service, d.depends_on)))
    links = []
    for d, raw in dependencies:
        sid, did = known.get(("business_services", d.service)), known.get(("business_services", d.depends_on))
        if not sid or not did or sid == did:
            bad("dependency", "unknown or self-referencing service reference", raw)
        else:
            links.append(dict(t=tenant_id, s=sid, d=did, ty=d.dependency_type, r=d.redundant, c=d.confidence, p=prov))
    for part in _parts(links):
        execute_many(conn, """INSERT INTO service_dependencies (tenant_id, service_id, depends_on_id, dependency_type,
                                redundant, confidence, provenance)
                              VALUES (:t, :s, :d, :ty, :r, :c, CAST(:p AS jsonb))
                              ON CONFLICT (tenant_id, service_id, depends_on_id) DO UPDATE SET
                                dependency_type = EXCLUDED.dependency_type, redundant = EXCLUDED.redundant,
                                confidence = EXCLUDED.confidence, updated_at = now()""", part)
    accepted += len(links)

    identities = parsed("identities", IdentityIn)
    resolve("assets", (x for i, _ in identities for x in i.authorized_assets))
    people = []
    for i, raw in identities:
        if all(("assets", x) in known for x in i.authorized_assets):
            people.append(i)
        else:
            bad("identity", "unknown asset reference in authorized_assets", raw)
    for part in _parts(people):
        execute_many(conn, """INSERT INTO identities (tenant_id, external_id, principal_type, display_name,
                       status, roles, provenance, owner)
                     VALUES (:t, :e, :pt, :dn, :st, CAST(:r AS jsonb), CAST(:p AS jsonb), :o)
                     ON CONFLICT (tenant_id, external_id) DO UPDATE SET principal_type = EXCLUDED.principal_type,
                       display_name = EXCLUDED.display_name, status = EXCLUDED.status, roles = EXCLUDED.roles,
                       owner = EXCLUDED.owner, updated_at = now(), version = identities.version + 1""",
                     [dict(t=tenant_id, e=i.external_id, pt=i.principal_type, dn=i.display_name, st=i.status,
                           r=jdump(i.roles), p=prov, o=(i.owner or "").strip() or None) for i in part])
        resolve("identities", (i.external_id for i in part))
        execute_many(conn, """INSERT INTO identity_assets (tenant_id, identity_id, asset_id, provenance)
                              VALUES (:t, :i, :a, CAST(:p AS jsonb)) ON CONFLICT DO NOTHING""",
                     [dict(t=tenant_id, i=known[("identities", i.external_id)], a=known[("assets", x)], p=prov)
                      for i in part for x in i.authorized_assets])
    accepted += len(people)

    components = parsed("components", ComponentIn)
    resolve("assets", (c.asset for c, _ in components))
    parts_ok = []
    for c, raw in components:
        aid = known.get(("assets", c.asset))
        if not aid:
            bad("component", "unknown asset reference", raw)
            continue
        parts_ok.append(dict(t=tenant_id, a=aid, n=c.name, v=c.vendor, pr=c.product, ver=c.version, purl=c.purl,
                             cpe=c.cpe, p=prov))
        touched.add(str(aid))
    for part in _parts(parts_ok):
        execute_many(conn, """INSERT INTO software_components (tenant_id, asset_id, name, vendor, product,
                                component_version, purl, cpe, provenance)
                              VALUES (:t, :a, :n, :v, :pr, :ver, :purl, :cpe, CAST(:p AS jsonb))
                              ON CONFLICT (tenant_id, asset_id, name, vendor, product, component_version)
                              DO UPDATE SET updated_at = now(), purl = EXCLUDED.purl, cpe = EXCLUDED.cpe,
                                removed_at = NULL""", part)
    accepted += len(parts_ok)

    matches = match_findings(conn, tenant_id, sorted(touched))
    # Only the touched assets' findings can have changed here; a very large set falls back to the whole tenant.
    enqueue_for_assets(conn, tenant_id, "detect.findings", touched)
    enqueue_for_assets(conn, tenant_id, "risk.recompute", touched)
    # Services, dependencies and identities belong to the tenant, not to one asset: project everything.
    # So does a bundle that touched nothing, which costs one comparison and keeps the behaviour simple.
    whole = bool(sections["services"] or sections["dependencies"] or sections["identities"]) or not touched
    enqueue_projection(conn, tenant_id, None if whole else touched)
    job = _finish_job(conn, job_id, accepted, 0, quarantined, {"finding_matches": matches, "source": source})
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="inventory.import", object_type="import_job",
          object_id=job_id, reason=f"accepted={accepted} quarantined={quarantined}",
          after={"accepted": accepted, "quarantined": quarantined}, correlation_id=correlation_id)
    return job


def import_sbom(conn: Connection, tenant_id: str, actor_id: str | None, asset_external_id: str, doc: Any,
                correlation_id: str | None = None, file_sha256: str | None = None,
                digest_checked: bool = False) -> dict[str, Any] | None:
    """Import a CycloneDX or SPDX SBOM as the component list of ONE asset. Returns None if the asset is unknown.

    The SBOM replaces what an earlier SBOM import recorded for the same asset: components that are no
    longer listed are marked removed (their findings resolve on the next match). Components that came
    from a manual inventory import are left alone. Raises ``SbomError`` for an unusable document."""
    asset_id = scalar(conn, "SELECT id FROM assets WHERE external_id = :e", e=asset_external_id)
    if asset_id is None:
        return None
    parsed = parse_sbom(doc)
    meta, fmt = parsed["meta"], parsed["format"]
    differences: list[dict[str, Any]] = []
    job_id = _start_job(conn, tenant_id, "sbom", actor_id, len(parsed["components"]) + len(parsed["rejected"]))
    quarantined = 0
    for reason, raw in parsed["rejected"]:
        _quarantine(conn, tenant_id, "sbom:component", reason, raw, job_id)
        quarantined += 1
    accepted = duplicates = 0
    kept: list[Any] = []
    for c in parsed["components"]:
        prov = jdump({"source": fmt, "import_job_id": job_id, "parser_version": parsed["parser_version"],
                      "sbom_serial_number": meta["serial_number"], "sbom_version": meta["bom_version"],
                      "bom_ref": c["bom_ref"], "component_type": c["type"]})
        have = one(conn, """SELECT id, removed_at, purl, cpe, hashes, provenance->>'source' AS source FROM software_components
                            WHERE asset_id = :a AND name = :n AND vendor IS NOT DISTINCT FROM :v
                              AND product IS NOT DISTINCT FROM :pr AND component_version IS NOT DISTINCT FROM :ver""",
                   a=asset_id, n=c["display_name"], v=c["vendor"], pr=c["product"], ver=c["version"])
        if have and (alg := hash_conflict(have["hashes"] or {}, c["hashes"])):
            differences.append({"component": c["display_name"], "version": c["version"], "algorithm": alg,
                                "compared_with": "the earlier record for this asset",
                                "earlier": have["hashes"][alg], "now": c["hashes"][alg]})
        if have and have["removed_at"] is None and (have["purl"], have["cpe"], have["hashes"] or {}) == (
                c["purl"], c["cpe"], c["hashes"]):
            duplicates += 1
            kept.append(have["id"])
            continue
        if have:
            execute(conn, """UPDATE software_components SET purl = :purl, cpe = :cpe, removed_at = NULL,
                               hashes = CAST(:h AS jsonb), updated_at = now(), version = version + 1,
                               provenance = CASE WHEN provenance->>'source' IN ('cyclonedx', 'spdx')
                                                 THEN CAST(:p AS jsonb) ELSE provenance END WHERE id = :i""",
                    purl=c["purl"], cpe=c["cpe"], h=jdump(c["hashes"]), p=prov, i=have["id"])
            kept.append(have["id"])
        else:
            kept.append(scalar(conn, """INSERT INTO software_components (tenant_id, asset_id, name, vendor, product,
                                          component_version, purl, cpe, hashes, provenance)
                                        VALUES (:t, :a, :n, :v, :pr, :ver, :purl, :cpe, CAST(:h AS jsonb),
                                                CAST(:p AS jsonb)) RETURNING id""",
                               t=tenant_id, a=asset_id, n=c["display_name"], v=c["vendor"], pr=c["product"],
                               ver=c["version"], purl=c["purl"], cpe=c["cpe"], h=jdump(c["hashes"]), p=prov))
        accepted += 1
    removed = execute(conn, """UPDATE software_components SET removed_at = now(), updated_at = now(),
                                 version = version + 1
                               WHERE asset_id = :a AND removed_at IS NULL
                                 AND provenance->>'source' IN ('cyclonedx', 'spdx')
                                 AND NOT (id = ANY(:k))""", a=asset_id, k=kept)
    differences += _hash_differences_elsewhere(conn, asset_id, parsed["components"])
    matches = match_findings(conn, tenant_id, [str(asset_id)])
    enqueue_for_assets(conn, tenant_id, "detect.findings", [str(asset_id)])
    enqueue_for_assets(conn, tenant_id, "risk.recompute", [str(asset_id)])
    enqueue_projection(conn, tenant_id, [str(asset_id)])
    stated = sum(1 for c in parsed["components"] if c["hashes"])
    detail = {"source": fmt, "asset": asset_external_id, "sbom": meta, "sha256": sha256_json(doc),
              "components_removed": removed, "finding_matches": matches,
              "integrity": {
                  "file_sha256": file_sha256,
                  # True only when the uploader supplied a digest and the uploaded bytes matched it.
                  "document_digest": "matched the supplied digest" if digest_checked else "not checked: no digest supplied",
                  "signature": "not verified",
                  "components_with_hashes": stated, "components_without_hashes": len(parsed["components"]) - stated,
                  # Stated hashes are compared with earlier statements, never with the artifact itself.
                  "hash_differences": len(differences), "hash_difference_examples": differences[:20]}}
    job = _finish_job(conn, job_id, accepted, duplicates, quarantined, detail)
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="sbom.import", object_type="import_job",
          object_id=job_id, reason=f"accepted={accepted} duplicates={duplicates} quarantined={quarantined} "
                                   f"removed={removed}", after=detail, correlation_id=correlation_id)
    return job


def _hash_differences_elsewhere(conn: Connection, asset_id: Any, components: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Components of this document whose package URL another asset of the tenant records with a
    different hash under the same algorithm. A difference is a reason to look, not proof of tampering:
    two tools may hash different files of one package."""
    mine = {c["purl"]: c for c in components if c["purl"] and c["hashes"]}
    if not mine:
        return []
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for r in rows(conn, """SELECT sc.purl, sc.hashes, a.external_id FROM software_components sc
                           JOIN assets a ON a.id = sc.asset_id
                           WHERE sc.purl = ANY(:p) AND sc.removed_at IS NULL AND sc.asset_id <> :a
                             AND sc.hashes <> '{}'::jsonb ORDER BY sc.purl, a.external_id""",
                  p=sorted(mine), a=asset_id):
        c = mine[r["purl"]]
        alg = hash_conflict(r["hashes"], c["hashes"])
        if alg and r["purl"] not in seen:
            seen.add(r["purl"])
            out.append({"component": c["display_name"], "version": c["version"], "algorithm": alg,
                        "compared_with": f"asset {r['external_id']}", "earlier": r["hashes"][alg], "now": c["hashes"][alg]})
    return out


def import_events(conn: Connection, tenant_id: str, tenant_slug: str, actor_id: str | None,
                  raw_events: list[Any], correlation_id: str | None = None) -> dict[str, Any]:
    job_id = _start_job(conn, tenant_id, "events", actor_id, len(raw_events))
    accepted = duplicates = quarantined = 0
    valid: list[tuple[Any, EventIn]] = []
    for raw in raw_events:
        try:
            ev = EventIn.model_validate(raw)
        except ValidationError as e:
            quarantined += 1
            _quarantine(conn, tenant_id, "event", "schema: " + _reason(e), raw, job_id)
            continue
        if ev.tenant_id is not None and ev.tenant_id not in (tenant_slug, str(tenant_id)):
            quarantined += 1
            _quarantine(conn, tenant_id, "event", "cross_tenant_reference: payload tenant_id does not match "
                        "the authenticated tenant", raw, job_id)
            continue
        valid.append((raw, ev))
    # One lookup for the batch's asset references and one batched insert, instead of two
    # statements per event. RLS still scopes the lookup to the authenticated tenant.
    wanted = sorted({ev.asset_external_id for _, ev in valid})
    asset_ids = {r["external_id"]: r["id"] for r in rows(
        conn, "SELECT external_id, id FROM assets WHERE external_id = ANY(:e)", e=wanted)} if wanted else {}
    params = []
    for raw, ev in valid:
        asset_id = asset_ids.get(ev.asset_external_id)
        if not asset_id:
            quarantined += 1
            _quarantine(conn, tenant_id, "event", "unknown_asset_reference", raw, job_id)
            continue
        params.append({"t": tenant_id, "eid": ev.event_id, "src": ev.source, "sv": ev.schema_version,
                       "obs": ev.observed_at, "cls": ev.event_class, "out": ev.outcome, "sev": ev.severity,
                       "aid": asset_id, "attrs": jdump(ev.attributes), "ref": ev.evidence_ref,
                       "clf": ev.classification, "h": sha256_json(raw), "j": job_id,
                       "p": jdump({"source": ev.source, "import_job_id": job_id, "parser_version": "event-1.0"})})
    accepted = execute_many(conn, """
        INSERT INTO events (tenant_id, event_id, source, schema_version, observed_at, event_class, outcome,
           severity, asset_id, attributes, evidence_ref, classification, raw_sha256, import_job_id, provenance)
        VALUES (:t, :eid, :src, :sv, :obs, :cls, :out, :sev, :aid, CAST(:attrs AS jsonb), :ref, :clf, :h, :j,
           CAST(:p AS jsonb))
        ON CONFLICT (tenant_id, source, event_id) DO NOTHING""", params)
    duplicates = len(params) - accepted
    if accepted:
        # Events enter the graph only through the alerts built on them; detection queues that projection.
        enqueue(conn, tenant_id, "detect.events", {"import_job_id": job_id})
    job = _finish_job(conn, job_id, accepted, duplicates, quarantined, {})
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="events.import", object_type="import_job",
          object_id=job_id, reason=f"accepted={accepted} duplicates={duplicates} quarantined={quarantined}",
          after={"accepted": accepted, "duplicates": duplicates, "quarantined": quarantined},
          correlation_id=correlation_id)
    return job
