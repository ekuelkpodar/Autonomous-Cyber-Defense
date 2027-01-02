import { FormEvent } from "react";
import type { Me } from "./App";
import { api, download } from "./api";
import { Async, KV, Label, Page, State, Table, short, useAction, useFetch, when } from "./ui";

type P = { me: Me; arg?: string };
const canWrite = (me: Me) => ["analyst", "tenant_admin"].includes(me.user.role);
const canReview = (me: Me) => ["approver", "tenant_admin"].includes(me.user.role);
const canExport = (me: Me) => ["analyst", "auditor", "tenant_admin"].includes(me.user.role);
const ORDER = ["fail", "expired", "unknown", "not_assessed", "exception", "pass"];
const endOfDay = (d: FormDataEntryValue | null) => new Date(`${d}T23:59:59`).toISOString();

export function Compliance({ me, arg }: P) {
  if (arg?.startsWith("c-")) return <ControlDetail me={me} id={arg.slice(2)} />;
  if (arg?.startsWith("o-")) return <ObligationDetail me={me} id={arg.slice(2)} />;
  return <Matrix me={me} />;
}

function Matrix({ me }: { me: Me }) {
  const sum = useFetch("/compliance/summary");
  const obligations = useFetch("/obligations");
  const controls = useFetch("/controls");
  const act = useAction();
  const vend = useFetch("/vendors");
  const enc = useFetch("/encryption/posture");
  const exl = useFetch("/exercises");
  const exc = useFetch("/exercises/controls");
  const encSaid: Record<string, string> = { gap: "stated posture does not meet the requirement", posture_unknown: "posture stated as unknown", not_stated: "no posture stated", no_criticality: "asset has no criticality", no_requirement_for_this_criticality: "no requirement declared for this criticality", meets_requirement: "statement meets the requirement" };
  const partSaid: Record<string, string> = { met: "yes", gap: "no", unknown: "unknown", not_stated: "not stated", not_required: "not required" };
  const excSaid: Record<string, string> = { gap_reported: "an outcome was not detected", named_but_not_tested: "named but not tested", detected_or_blocked_in_this_exercise: "detected or blocked in this exercise" };
  const secrets = useFetch("/secrets/records");
  const vact = useAction();
  const said = (v: string) => v.replace(/_/g, " ");
  const reviewVendor = (id: string, decision: string) => vact.run(async () => { await api(`/vendor-assessments/${id}/review`, { method: "POST", body: { decision } }); vend.reload(); });
  const exportIt = () => act.run(async () => {
    const e = await api("/exports/compliance", { method: "POST" });
    await download(`/exports/${e.id}/download`, `acip-compliance-${e.id}.zip`);
    return `Export ${short(e.id)} created: ${Object.keys(e.manifest.files).length} files, manifest signed (${e.signature_algorithm}).`;
  });
  return (
    <Page title="Controls and obligations" sub="Status is worked out from reviewed evidence each time this page loads. Missing, unreviewed or expired evidence never counts as a pass."
          actions={canExport(me) && <button disabled={act.busy} onClick={exportIt}>Export compliance bundle</button>}>
      {act.status}
      <Async q={sum}>{(s) => (
        <>
          <div className="banner">{s.disclaimer}</div>
          {s.controls.total > 0 && (
            <div className="card">
              <h2>Controls by status</h2>
              <p>{ORDER.map((k) => <span key={k} style={{ marginRight: 14 }}><State v={k} /> <strong data-status={k}>{s.controls.by_status[k]}</strong></span>)}</p>
              <p className="muted small">{s.controls.total} controls · {s.controls.pending_evidence_reviews} evidence item(s) awaiting review · {s.obligations.applicability_not_reviewed} of {s.obligations.total} obligations without an applicability review · rules {s.rules_version}</p>
            </div>
          )}
        </>
      )}</Async>
      <h2>Obligations</h2>
      <Async q={obligations} empty="No obligations. Import a control catalog (POST /imports/compliance) to begin.">{(d) => (
        <Table caption="Obligations" rows={d.items} onRow={(o: any) => { window.location.hash = `#/compliance/o-${o.id}`; }} cols={[
          { h: "Obligation", r: (o: any) => <><strong>{o.obligation_ref}</strong> {o.title} <Label v={o.data_label} /></> },
          { h: "Kind", r: (o: any) => o.kind.replace(/_/g, " ") }, { h: "Version", r: (o: any) => o.obligation_version },
          { h: "Applicability", r: (o: any) => <State v={o.applicability} /> },
          { h: "Reviewed mappings", r: (o: any) => `${o.reviewed_mappings} of ${o.mapped_controls}` },
          { h: "Status", r: (o: any) => <State v={o.status} /> }, { h: "Why", r: (o: any) => <span className="small">{o.reason}</span> }]} />
      )}</Async>
      <h2>Controls</h2>
      <Async q={controls} empty="No controls.">{(d) => (
        <Table caption="Controls" rows={d.items} onRow={(c: any) => { window.location.hash = `#/compliance/c-${c.id}`; }} cols={[
          { h: "Control", r: (c: any) => <><strong>{c.control_ref}</strong> {c.title} <Label v={c.data_label} /></> },
          { h: "Catalog", r: (c: any) => `${c.framework} ${c.framework_version}` }, { h: "Owner", r: (c: any) => c.owner ?? "—" },
          { h: "Status", r: (c: any) => <State v={c.status} /> },
          { h: "Counts until", r: (c: any) => c.status_valid_until ? when(c.status_valid_until) : "—" },
          { h: "Why", r: (c: any) => <span className="small">{c.reason}</span> }]} />
      )}</Async>
      {enc.data && <div className="card" data-testid="encryption-posture">
        <h3>Encryption posture against declared requirements</h3>
        {enc.data.requirements.length === 0 ? <p className="state">No encryption requirement is declared for any criticality. A reviewer declares one through the API; a posture is then a person's statement per asset.</p>
          : <p className="small">Requirements declared for criticality {enc.data.requirements.map((r: any) => `${r.criticality} (at rest ${r.at_rest_required ? "required" : "not required"}, in transit ${r.in_transit_required ? "required" : "not required"})`).join("; ")}.</p>}
        {enc.data.complete !== true ? <p role="status">Not shown: {enc.data.reason}</p>
          : enc.data.requirements.length > 0 && <><p className="small">{enc.data.totals.gap} of {enc.data.totals.assets} assets have a stated gap; {enc.data.totals.not_stated} have no posture stated; {enc.data.totals.meets_requirement} have a statement that meets the requirement.</p>
            <Table caption="Stated encryption posture per asset" rows={enc.data.items.slice(0, 25).map((i: any) => ({ ...i, id: i.asset.id }))} cols={[
              { h: "Asset", r: (i: any) => <>{i.asset.name} <span className="muted">criticality {i.asset.criticality ?? "not set"}</span></> },
              { h: "At rest", r: (i: any) => i.at_rest ? partSaid[i.at_rest] : <span className="muted">not judged</span> },
              { h: "In transit", r: (i: any) => i.in_transit ? partSaid[i.in_transit] : <span className="muted">not judged</span> },
              { h: "Against the requirement", r: (i: any) => i.state === "meets_requirement" ? encSaid[i.state] : <span className="tag s-medium">{encSaid[i.state]}</span> }]} /></>}
        <p className="muted small">{enc.data.caution}</p>
      </div>}
      {exl.data && exc.data && <div className="card" data-testid="exercise-outcomes">
        <h3>Approved exercise outcomes</h3>
        {exl.data.exercises.length === 0 ? <p className="state">No exercise outcome list has been imported. An operator supplies one through the API in the format <code>{exl.data.format}</code>, with the exercise's approval reference.</p>
          : <><Table caption="Exercises on record" rows={exl.data.exercises} cols={[
              { h: "Exercise", r: (e: any) => e.name }, { h: "Held on", r: (e: any) => e.held_on },
              { h: "Approval, as stated", r: (e: any) => e.approval_reference },
              { h: "Results as reported", r: (e: any) => `${e.results.not_detected} not detected, ${e.results.detected} detected, ${e.results.blocked} blocked, ${e.results.not_tested} not tested` }]} />
            {exc.data.controls.length === 0 ? <p className="state">The newest exercise names none of this tenant's controls.</p>
              : <Table caption="Controls the newest exercise names" rows={exc.data.controls.map((c: any) => ({ ...c, id: c.control.id }))} cols={[
                  { h: "Control", r: (c: any) => <><code>{c.control.control_ref}</code> {c.control.title}</> },
                  { h: "In this exercise", r: (c: any) => c.state === "detected_or_blocked_in_this_exercise" ? excSaid[c.state] : <span className="tag s-medium">{excSaid[c.state]}</span> },
                  { h: "Outcomes", r: (c: any) => c.outcomes.map((o: any) => `${o.outcome_ref}: ${o.result.replace(/_/g, " ")}${o.technique_id ? ` (resembles ${o.technique_id}${o.technique_in_bundled_list === false ? ", not in the bundled list" : ""})` : ""}`).join("; ") }]} />}
            <p className="small">{exc.data.wording}</p></>}
        <p className="muted small">{exl.data.caution}</p>
      </div>}
      {vend.data && <div className="card" data-testid="vendors">
        <h2>Vendor assessments</h2>
        {vend.data.complete !== true ? <p role="status">Not shown: {vend.data.reason}</p>
          : vend.data.vendors.length === 0 ? <p className="state">No vendor is recorded. Vendors and assessments are added through the API (PUT /vendors).</p>
          : <Table caption="Vendors and their newest assessment" rows={vend.data.vendors.map((v: any) => ({ ...v, id: v.vendor.id }))} cols={[
            { h: "Vendor", r: (v: any) => <>{v.vendor.name}{v.vendor.provides && <><br /><span className="muted">{v.vendor.provides}</span></>}</> },
            { h: "State", r: (v: any) => v.state === "accepted" ? "accepted by a second person" : <span className="tag s-medium">{said(v.state)}</span> },
            { h: "Conclusion", r: (v: any) => v.latest_assessment ? <>{said(v.latest_assessment.conclusion)}<br /><span className="muted">valid until {v.latest_assessment.valid_until}; {v.latest_assessment.sources.length} source(s)</span></> : "—" },
            { h: "Review", r: (v: any) => !v.latest_assessment ? "—" : v.latest_assessment.review ? `${v.latest_assessment.review.decision} ${when(v.latest_assessment.review.at)}`
              : !canReview(me) ? <span className="muted">waiting for a reviewer</span> : v.latest_assessment.assessed_by === me.user.id ? <span className="muted">you wrote it; another person must review it</span>
              : <span className="actions"><button disabled={vact.busy} onClick={() => reviewVendor(v.latest_assessment.id, "accepted")}>Accept</button><button disabled={vact.busy} onClick={() => reviewVendor(v.latest_assessment.id, "rejected")}>Reject</button></span> }]} />}
        {vact.status}
        <p className="muted small">{vend.data.caution}</p>
      </div>}
      {secrets.data && <div className="card" data-testid="secret-records">
        <h2>Secret metadata and rotation</h2>
        {secrets.data.complete !== true ? <p role="status">Not shown: {secrets.data.reason}</p>
          : secrets.data.items.length === 0 ? <p className="state">No secret is recorded. Records hold names and dates only, never a value; they are added through the API (PUT /secrets/records).</p>
          : <><p className="small">{secrets.data.totals.active} active records: {secrets.data.totals.rotation.overdue} overdue for rotation, {secrets.data.totals.rotation.no_period_stated + secrets.data.totals.rotation.no_rotation_stated} without a stated period or rotation, {secrets.data.totals.expiry.expired} expired.</p>
            <Table caption="Secret records" rows={secrets.data.items} cols={[
              { h: "Name", r: (x: any) => <code>{x.external_id}</code> }, { h: "Kind", r: (x: any) => said(x.kind) },
              { h: "Owner", r: (x: any) => x.owner ?? <span className="tag s-medium">none stated</span> },
              { h: "Rotation", r: (x: any) => x.rotation.state === "overdue" ? <span className="tag s-high">overdue by {x.rotation.days_overdue} days</span> : said(x.rotation.state) },
              { h: "Expiry", r: (x: any) => x.expiry.state === "expired" ? <span className="tag s-high">expired</span> : said(x.expiry.state) }]} /></>}
        <p className="muted small">{secrets.data.caution}</p>
      </div>}
    </Page>
  );
}

function ControlDetail({ me, id }: { me: Me; id: string }) {
  const q = useFetch(`/controls/${id}`);
  const assets = useFetch("/assets?limit=200");
  const catalogue = useFetch("/countermeasures");
  const linkCountermeasure = (ev: FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    const form = ev.currentTarget, fd = new FormData(form);
    act.run(async () => { await api(`/controls/${id}/countermeasures`, { method: "POST", body: { countermeasure: fd.get("countermeasure"), note: fd.get("note") || null } }); form.reset(); q.reload(); return "Link submitted. It is shown elsewhere only after a different person accepts it."; });
  };
  const withdrawLink = (linkId: string) => act.run(async () => { await api(`/control-countermeasures/${linkId}/withdraw`, { method: "POST" }); q.reload(); return "Link withdrawn."; });
  const act = useAction();
  const setAssets = (ev: FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    const fd = new FormData(ev.currentTarget);
    // The list offers the newest 200 assets only. An asset already in scope that the list could not show is kept:
    // it cannot be unticked here, so leaving it out of the request would remove it unseen.
    const offered = new Set((assets.data?.items || []).map((a: any) => a.id));
    const unseen = (q.data?.assets || []).map((a: any) => a.id).filter((x: string) => !offered.has(x));
    act.run(async () => { await api(`/controls/${id}/assets`, { method: "POST", body: { asset_ids: [...fd.getAll("assets"), ...unseen] } }); q.reload(); return "Scope saved. Risk scores for these assets are being recomputed."; });
  };
  const outcome = (r: any) => `Review outcome: ${String(r.outcome).replace(/_/g, " ")}.`;
  const review = (path: string, decision: string) => act.run(async () => { const r = await api(path, { method: "POST", body: { decision } }); q.reload(); return outcome(r); });
  const submit = (ev: FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    const form = ev.currentTarget, fd = new FormData(form);
    act.run(async () => {
      const e = await api("/evidence", { method: "POST", body: { content_text: fd.get("content"), description: fd.get("description"), classification: "internal", valid_until: endOfDay(fd.get("valid_until")) } });
      await api(`/controls/${id}/evidence`, { method: "POST", body: { evidence_id: e.id, result: fd.get("result") } });
      form.reset(); q.reload();
      return "Evidence submitted. It does not count until a different person accepts it.";
    });
  };
  const requestException = (ev: FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    const form = ev.currentTarget, fd = new FormData(form);
    act.run(async () => { await api(`/controls/${id}/exceptions`, { method: "POST", body: { reason: fd.get("reason"), expires_at: endOfDay(fd.get("expires_at")) } }); form.reset(); q.reload(); return "Exception requested. It has no effect until a different person approves it."; });
  };
  const buttons = (path: string, row: any) => row.review_status !== "pending" ? null
    : !canReview(me) ? <span className="muted small">awaiting a reviewer</span>
    : row.submitted_by === me.user.id ? <span className="muted small">a different person must review this</span>
    : <span className="actions"><button className="primary" disabled={act.busy} onClick={() => review(path, "accept")}>Accept</button><button disabled={act.busy} onClick={() => review(path, "reject")}>Reject</button></span>;
  return (
    <Page title="Control" sub={<a href="#/compliance">All controls and obligations</a>}>
      {act.status}
      <Async q={q}>{(c) => (
        <>
          <div className="card">
            <h2>{c.control_ref} {c.title} <State v={c.status} /> <Label v={c.data_label} /></h2>
            <KV items={[["Why this status", c.reason], ["Counts until", c.status_valid_until ? when(c.status_valid_until) : "—"], ["Evaluated", when(c.evaluated_at)],
              ["Catalog", `${c.framework} ${c.framework_version}`], ["Owner", c.owner], ["Description", c.description],
              ["Source", c.source_url ? <a href={c.source_url} rel="noreferrer noopener" target="_blank">{c.source_url}</a> : "—"],
              ["Required by", c.obligations.length ? c.obligations.map((o: any) => <span key={o.id}><a href={`#/compliance/o-${o.id}`}>{o.obligation_ref}</a> <span className="muted small">({o.mapping_status} mapping)</span> </span>) : "no obligation"]]} />
          </div>
          <h2>Evidence</h2>
          {c.evidence.length ? <Table caption="Evidence linked to this control" rows={c.evidence} cols={[
            { h: "Evidence", r: (e: any) => e.description ?? e.uri }, { h: "Says", r: (e: any) => <State v={e.result} /> },
            { h: "Review", r: (e: any) => <State v={e.review_status} /> },
            { h: "Validity", r: (e: any) => e.expired ? <State v="expired" /> : `until ${when(e.valid_until)}` },
            { h: "Content", r: (e: any) => e.integrity_ok === false ? <State v="hash mismatch" /> : e.integrity_ok ? "hash verified" : <code title={e.sha256}>{short(e.sha256, 12)}</code> },
            { h: "Decision", r: (e: any) => buttons(`/control-evidence/${e.id}/review`, e) }]} />
            : <p className="state">No evidence linked. This control is not assessed.</p>}
          {canWrite(me) && (
            <form className="card form" onSubmit={submit}>
              <strong>Submit evidence</strong>
              <label>Description<input name="description" required maxLength={300} /></label>
              <label>Evidence text or reference<textarea name="content" required rows={3} /></label>
              <label>What it shows<select name="result"><option value="pass">The control is met (pass)</option><option value="fail">The control is not met (fail)</option></select></label>
              <label>Valid until<input name="valid_until" type="date" required /></label>
              <button disabled={act.busy}>Submit for review</button>
            </form>
          )}
          <h2>Applies to assets</h2>
          <p className="muted small">The reviewed status of this control feeds the control-gap part of the risk score for the assets listed here. A control that is not assessed, unknown or expired contributes nothing.</p>
          {c.assets.length ? <ul>{c.assets.map((a: any) => <li key={a.id}>{a.name} <code>{a.external_id}</code></li>)}</ul> : <p className="muted">Not scoped to any asset, so it does not affect any risk score.</p>}
          {canWrite(me) && assets.data?.items.length > 0 && (
            <form className="card form" onSubmit={setAssets}>
              <label>Assets this control applies to<select name="assets" multiple size={Math.min(6, Math.max(2, assets.data.items.length))} defaultValue={c.assets.map((a: any) => a.id)} key={c.assets.map((a: any) => a.id).join()}>
                {assets.data.items.map((a: any) => <option key={a.id} value={a.id}>{a.name} ({a.external_id})</option>)}</select></label>
              {assets.data.next_cursor && <p className="muted small" data-testid="scope-partial">Only the newest {assets.data.items.length} assets are offered here; more exist. An asset already in scope that is not in this list stays in scope when you save.</p>}
              <button disabled={act.busy}>Save scope</button>
            </form>
          )}
          <h2>D3FEND countermeasures this control is meant to implement</h2>
          <p className="muted small">{c.countermeasure_note}</p>
          {c.countermeasures.length ? <Table caption="Countermeasures linked to this control" rows={c.countermeasures} cols={[
            { h: "Countermeasure", r: (m: any) => <><code>{m.external_id}</code> {m.label} <span className="muted">({m.tactic})</span></> },
            { h: "Note", r: (m: any) => m.note ?? "—" }, { h: "Review", r: (m: any) => <State v={m.review_status} /> },
            { h: "Decision", r: (m: any) => <>{buttons(`/control-countermeasures/${m.id}/review`, m)} {canWrite(me) && m.review_status !== "rejected" && <button disabled={act.busy} onClick={() => withdrawLink(m.id)}>Withdraw</button>}</> }]} />
            : <p className="muted">No countermeasure linked.</p>}
          {canWrite(me) && catalogue.data?.items.length > 0 && (
            <form className="card form" onSubmit={linkCountermeasure}>
              <strong>Link a countermeasure</strong>
              <label>Countermeasure (loaded D3FEND subset)<select name="countermeasure" required>{catalogue.data.items.map((m: any) => <option key={m.external_id} value={m.external_id}>{m.external_id} {m.label} ({m.tactic})</option>)}</select></label>
              <label>Note (optional)<input name="note" maxLength={1000} /></label>
              <button disabled={act.busy}>Submit link for review</button>
            </form>
          )}
          <h2>Exceptions</h2>
          {c.exceptions.length ? <Table caption="Exceptions" rows={c.exceptions} cols={[
            { h: "Reason", r: (e: any) => e.reason }, { h: "Review", r: (e: any) => <State v={e.review_status} /> },
            { h: "Expires", r: (e: any) => e.expired ? <State v="expired" /> : when(e.expires_at) },
            { h: "Decision", r: (e: any) => buttons(`/control-exceptions/${e.id}/review`, e) }]} /> : <p className="muted">No exceptions.</p>}
          {canWrite(me) && (
            <form className="card form" onSubmit={requestException}>
              <strong>Request a time-limited exception</strong>
              <label>Reason<textarea name="reason" required minLength={10} rows={2} /></label>
              <label>Expires on (at most a year ahead)<input name="expires_at" type="date" required /></label>
              <button disabled={act.busy}>Request exception</button>
            </form>
          )}
        </>
      )}</Async>
    </Page>
  );
}

function ObligationDetail({ me, id }: { me: Me; id: string }) {
  const q = useFetch(`/obligations/${id}`);
  const act = useAction();
  const submit = (ev: FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    const fd = new FormData(ev.currentTarget);
    act.run(async () => {
      await api(`/obligations/${id}/review`, { method: "POST", body: { applicability: fd.get("applicability"), rationale: fd.get("rationale"), reviewed_control_ids: fd.getAll("controls") } });
      q.reload();
      return "Review recorded.";
    });
  };
  return (
    <Page title="Obligation" sub={<a href="#/compliance">All controls and obligations</a>}>
      {act.status}
      <Async q={q}>{(o) => (
        <>
          <div className="card">
            <h2>{o.obligation_ref} {o.title} <State v={o.status} /> <Label v={o.data_label} /></h2>
            <KV items={[["Why this status", o.reason], ["Kind", o.kind.replace(/_/g, " ")], ["Version", o.obligation_version], ["Jurisdiction", o.jurisdiction], ["Effective", o.effective_date],
              ["Citation", o.citation], ["Scope", o.scope], ["Owner", o.owner], ["Source", o.source_url ? <a href={o.source_url} rel="noreferrer noopener" target="_blank">{o.source_url}</a> : "—"],
              ["Applicability", <><State v={o.applicability} /> {o.applicability_rationale}</>], ["Reviewed", o.reviewed_at ? when(o.reviewed_at) : "not yet"]]} />
          </div>
          <h2>Required controls</h2>
          <Table caption="Controls required by this obligation" rows={o.controls} onRow={(c: any) => { window.location.hash = `#/compliance/c-${c.id}`; }} cols={[
            { h: "Control", r: (c: any) => <><strong>{c.control_ref}</strong> {c.title}</> }, { h: "Mapping", r: (c: any) => <State v={c.mapping_status} /> },
            { h: "Control status", r: (c: any) => <State v={c.status} /> }, { h: "Why", r: (c: any) => <span className="small">{c.reason}</span> }]} />
          {canReview(me) ? (
            <form className="card form" onSubmit={submit}>
              <strong>Review applicability and mappings</strong>
              <p className="muted small">Only mappings you tick count towards this obligation. Whether an obligation applies is a judgement for a qualified person; the platform records it and does not make it.</p>
              <label>Applicability<select name="applicability" defaultValue={o.applicability === "not_applicable" ? "not_applicable" : "applicable"}><option value="applicable">Applicable</option><option value="not_applicable">Not applicable</option></select></label>
              <label>Rationale<textarea name="rationale" required minLength={10} rows={2} defaultValue={o.applicability_rationale ?? ""} /></label>
              <fieldset><legend>Reviewed control mappings</legend>
                {o.controls.map((c: any) => <label key={c.id}><input type="checkbox" name="controls" value={c.id} defaultChecked={c.mapping_status === "reviewed"} /> {c.control_ref} {c.title}</label>)}
              </fieldset>
              <button className="primary" disabled={act.busy}>Record review</button>
            </form>
          ) : <p className="muted">Applicability and mappings are reviewed by a user with the approver role.</p>}
        </>
      )}</Async>
    </Page>
  );
}
