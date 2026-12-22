from typing import Any

from sqlalchemy import Connection

from packages.compliance.service import asset_control_gaps
from packages.core.db import execute, jdump, rows
from packages.risk.scoring import RiskInputs, score


def recompute(conn: Connection, tenant_id: str, asset_ids: list[str] | None = None) -> int:
    """Recompute risk assessments for the open or candidate findings of the tenant, or of the given
    assets only when the change that triggered this is known to be limited to them."""
    n = 0
    gaps = asset_control_gaps(conn)
    scope = None if asset_ids is None else sorted({str(a) for a in asset_ids})
    drifted = {str(r["asset_id"]) for r in rows(conn, """SELECT DISTINCT asset_id FROM alerts
              WHERE rule_id = 'control-drift-reported' AND disposition = 'true_positive' AND status <> 'closed'""")}
    for f in rows(conn, """
        SELECT f.id, f.asset_id, f.status, f.match_basis, a.criticality, a.internet_exposed,
               v.external_id, v.cvss_score, v.epss, v.epss_date, v.kev_listed, v.namespace, v.updated_at AS vuln_updated
        FROM vulnerability_findings f JOIN assets a ON a.id = f.asset_id
        JOIN vulnerabilities v ON v.id = f.vulnerability_id WHERE f.status IN ('open','candidate')
          AND (CAST(:ids AS uuid[]) IS NULL OR f.asset_id = ANY(CAST(:ids AS uuid[])))""", ids=scope):
        # Control gap counts only when an analyst confirmed a reported drift on the asset.
        confirmed_drift = str(f["asset_id"]) in drifted
        # ... or from the reviewed status of the controls that apply to the asset. Controls with no
        # accepted, current evidence contribute nothing, so the input stays missing rather than zero.
        g = gaps.get(str(f["asset_id"]), {})
        gap = 1.0 if confirmed_drift else g.get("control_gap")
        inputs = RiskInputs(
            cvss_score=float(f["cvss_score"]) if f["cvss_score"] is not None else None,
            epss=float(f["epss"]) if f["epss"] is not None else None,
            criticality=f["criticality"], internet_exposed=f["internet_exposed"],
            control_gap=gap, kev_listed=bool(f["kev_listed"]))
        r = score(inputs)
        explanation = r["explanation"]
        if confirmed_drift:
            explanation += " Control gap is 1.00 because a reported control drift on this asset was confirmed by an analyst."
        if gap is not None and not confirmed_drift:
            explanation += (f" Control gap: {g['unmet_controls']} of {g['assessed_controls']} assessed control(s) "
                            f"on this asset are not met.")
        if f["status"] == "candidate":
            explanation = (f"CANDIDATE match ({f['match_basis']}): applicability is unverified and needs "
                           f"review. " + explanation)
        raw_inputs: dict[str, Any] = {
            "vulnerability": f["external_id"], "vulnerability_namespace": f["namespace"],
            "cvss_score": inputs.cvss_score, "epss": inputs.epss, "epss_date": f["epss_date"],
            "criticality": inputs.criticality, "internet_exposed": inputs.internet_exposed,
            "control_gap": inputs.control_gap,
            "control_gap_source": ("confirmed_drift_alert" if confirmed_drift
                                   else "reviewed_controls" if gap is not None else None),
            # The reviewed controls are named only when they are what the value came from.
            "control_gap_rule": None if confirmed_drift else g.get("rule"),
            "control_gap_controls": [] if confirmed_drift else g.get("controls", []),
            "control_gap_valid_until": None if confirmed_drift or gap is None else g.get("valid_until"),
            "kev_listed": inputs.kev_listed,
            "finding_status": f["status"], "vulnerability_updated_at": f["vuln_updated"],
            "missing_inputs": r["missing_inputs"]}
        execute(conn, """
            INSERT INTO risk_assessments (tenant_id, asset_id, finding_id, score, model_version, inputs,
               components, coverage, kev_flag, explanation, uncertainty)
            VALUES (:t, :a, :f, :s, :mv, CAST(:i AS jsonb), CAST(:c AS jsonb), :cov, :kev, :ex, :un)
            ON CONFLICT (tenant_id, finding_id, model_version) DO UPDATE SET score = EXCLUDED.score,
               inputs = EXCLUDED.inputs, components = EXCLUDED.components, coverage = EXCLUDED.coverage,
               kev_flag = EXCLUDED.kev_flag, explanation = EXCLUDED.explanation,
               uncertainty = EXCLUDED.uncertainty, computed_at = now(), updated_at = now()""",
                t=tenant_id, a=f["asset_id"], f=f["id"], s=r["score"], mv=r["model_version"],
                i=jdump(raw_inputs), c=jdump(r["components"]), cov=r["coverage"], kev=r["kev_flag"],
                ex=explanation, un=r["uncertainty"])
        n += 1
    return n
