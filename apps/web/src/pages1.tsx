import { FormEvent, useState } from "react";
import type { Me } from "./App";
import { api, qs } from "./api";
import { Async, KV, Label, More, Page, Sev, State, Table, num, short, useAction, useFetch, useSession, when } from "./ui";

type P = { me: Me; arg?: string };
const canWrite = (me: Me) => ["analyst", "tenant_admin"].includes(me.user.role);
const sum = (o: Record<string, number> = {}) => Object.values(o).reduce((a, b) => a + b, 0);

const SENSOR_PART_LINES = 5000;        // the server's limit per request
const SENSOR_PART_CHARS = 3_500_000;   // below the request's size limit
const SENSOR_MAX_LINES = 100_000;

export function Overview(_: P) {
  const q = useFetch("/overview");
  return (
    <Page title="Overview" sub="Counts are computed from this tenant's records at load time." actions={<button onClick={q.reload}>Refresh</button>}>
      <Async q={q}>{(d) => (
        <>
          {d.assets === 0 && <div className="banner">No inventory yet. Import assets on the <a href="#/imports">Imports</a> page.</div>}
          {d.outbox_dead > 0 && <div className="banner error" role="alert">{d.outbox_dead} background job(s) failed permanently. Detection or graph data may be incomplete.</div>}
          {d.outbox_backlog > 0 && <div className="banner warn">{d.outbox_backlog} background job(s) pending: alerts, risk and graph may lag behind imports.</div>}
          <div className="cards">
            <Stat label="Assets" v={d.assets} sub={`${d.assets_with_owner_and_criticality} with owner and criticality`} href="#/assets" />
            <Stat label="Open findings" v={d.findings_by_status.open ?? 0} sub={`${d.findings_by_status.candidate ?? 0} candidate (unverified)`} href="#/findings" />
            <Stat label="Active alerts" v={sum(d.alerts_by_status) - (d.alerts_by_status.closed ?? 0)} sub={Object.entries(d.open_alerts_by_severity).map(([k, n]) => `${n} ${k}`).join(", ") || "none"} href="#/alerts" />
            <Stat label="Incidents" v={sum(d.incidents_by_status)} sub={`${sum(d.incidents_by_status) - (d.incidents_by_status.closed ?? 0)} not closed`} href="#/incidents" />
            <Stat label="Events" v={d.events} sub={`latest observed ${when(d.latest_event_observed_at)}`} href="#/events" />
            <Stat label="Quarantined records" v={d.quarantined_unresolved} sub="invalid input kept for review" href="#/imports" />
          </div>
          <h2>Reference data freshness</h2>
          <Table caption="Reference datasets" rows={d.reference_datasets} cols={[
            { h: "Source", r: (f: any) => f.title }, { h: "Data", r: (f: any) => <Label v={f.data_classification} /> },
            { h: "Freshness", r: (f: any) => <State v={f.freshness} /> },
            { h: "Version", r: (f: any) => f.dataset?.dataset_version ?? "—" },
            { h: "Retrieved", r: (f: any) => when(f.dataset?.retrieved_at) },
            { h: "Records", r: (f: any) => f.dataset?.record_count ?? "—" }, { h: "Mode", r: (f: any) => f.mode }]} />
          <p className="muted">Asset data labels: {Object.entries(d.data_labels).map(([k, n]) => `${n} ${k}`).join(", ") || "none"} · policy {d.policy_version} · generated {when(d.generated_at)}</p>
        </>
      )}</Async>
    </Page>
  );
}
const Stat = ({ label, v, sub, href }: { label: string; v: number; sub: string; href: string }) => (
  <a className="card stat" href={href}><span className="statv">{v}</span><span className="statl">{label}</span><span className="muted">{sub}</span></a>
);

export function Assets(_: P) {
  const [f, setF] = useSession("assets", { q: "", cursor: "" });
  const [sel, setSel] = useState<string | null>(null);
  const q = useFetch(`/assets${qs(f)}`);
  const detail = useFetch(sel ? `/assets/${sel}` : null);
  const nh = useFetch("/identities/non-human");
  const cont = useFetch("/continuity/services");
  const cact = useAction();
  const bk = useFetch("/backups/services");
  const dc = useFetch("/devices/compliance");
  const dr = useFetch("/baselines/drift");
  const fw = useFetch("/firewall/assets");
  const dact = useAction();
  const driftSaid: Record<string, string> = { drifted: "differs from the baseline", no_baseline: "no baseline approved", not_compared: "not compared", matches_baseline: "matches the baseline" };
  const fwSaid: Record<string, string> = { differs_from_approved: "differs from the approved export", no_approved_export: "no approved export", same_rules_as_approved: "same rules as the approved export", newest_export_is_the_approved_one: "the newest export is the approved one" };
  const approveBaseline = (i: any) => dact.run(async () => { await api("/baselines", { method: "POST", body: { asset_id: i.asset.id } }); dr.reload(); });
  const approveExport = (i: any) => dact.run(async () => { await api(`/firewall/exports/${i.newest_export.id}/approve`, { method: "POST", body: {} }); fw.reload(); });
  const ar = useFetch("/access-review");
  const aact = useAction();
  const canReviewAccess = ["approver", "tenant_admin"].includes(_.me.user.role);
  const accessSaid: Record<string, string> = { never_reviewed: "never reviewed", kept_within_period: "kept, reviewed within the period", kept_longer_ago: "kept, reviewed longer ago", flagged_for_removal_and_still_stated: "flagged for removal; still stated in the inventory" };
  const decideAccess = (i: any, decision: string) => aact.run(async () => { await api("/access-review/decisions", { method: "POST", body: { identity_id: i.identity.id, asset_id: i.asset.id, decision } }); ar.reload(); });
  const bact = useAction();
  const [bf, setBf] = useState({ service_id: "", taken_at: "", label: "" });
  const backupSaid: Record<string, string> = { no_backup_recorded: "no backup recorded", no_objective_stated: "no recovery point objective stated", within_objective: "within the recovery point objective", older_than_objective: "older than the recovery point objective" };
  const copySaid: Record<string, string> = { none_attached: "no evidence attached", never_checked: "evidence never checked", copy_matches: "evidence copy matches its digest", copy_differs: "evidence copy differs from its digest", copy_missing: "evidence copy is missing", copy_not_held: "no evidence copy held here" };
  const recordBackup = (e: FormEvent) => { e.preventDefault(); bact.run(async () => {
    await api("/backups/records", { method: "POST", body: { service_id: bf.service_id, taken_at: new Date(bf.taken_at).toISOString(), label: bf.label } }); setBf({ ...bf, label: "" }); bk.reload(); }); };
  const [ex, setEx] = useState({ service_id: "", kind: "tabletop", held_on: "", scenario: "", recovery_minutes: "", data_loss_minutes: "" });
  const canRecord = ["analyst", "tenant_admin"].includes(_.me.user.role);
  const mins = (v: number | null) => v == null ? <span className="tag s-medium">none stated</span> : `${v} min`;
  const result: Record<string, string> = { met: "within objective", not_met: "over objective", not_measured: "not measured", no_objective_stated: "no objective stated" };
  const record = (e: FormEvent) => { e.preventDefault(); cact.run(async () => {
    await api("/continuity/exercises", { method: "POST", body: { service_id: ex.service_id, kind: ex.kind, held_on: ex.held_on, scenario: ex.scenario,
      recovery_minutes: ex.recovery_minutes === "" ? null : Number(ex.recovery_minutes), data_loss_minutes: ex.data_loss_minutes === "" ? null : Number(ex.data_loss_minutes) } });
    setEx({ ...ex, scenario: "", recovery_minutes: "", data_loss_minutes: "" }); cont.reload(); }); };
  const owner = (o: string | null) => o ?? <span className="tag s-medium">none stated</span>;
  return (
    <Page title="Assets" sub="Inventory imported for this tenant.">
      <div className="filters"><label>Search<input type="search" value={f.q} onChange={(e) => setF({ q: e.target.value, cursor: "" })} placeholder="name or external id" /></label>
        {f.cursor && <button onClick={() => setF({ ...f, cursor: "" })}>First page</button>}</div>
      <div className="split">
        <div>
          <Async paged q={q} empty="No assets match. Import inventory on the Imports page.">{(d) => (
            <Table caption="Assets" rows={d.items} selected={sel} onRow={(a: any) => setSel(a.id)} cols={[
              { h: "Name", r: (a: any) => <>{a.name} {a.safety_class !== "standard" && <span className="tag s-high">{a.safety_class} · observation-only</span>}</> },
              { h: "External ID", r: (a: any) => <code>{a.external_id}</code> }, { h: "Type", r: (a: any) => a.asset_type },
              { h: "Criticality", r: (a: any) => a.criticality ?? <span className="muted">unknown</span> },
              { h: "Internet exposed", r: (a: any) => a.internet_exposed === null ? <span className="muted">unknown</span> : a.internet_exposed ? "yes" : "no" },
              { h: "Services", r: (a: any) => a.services.join(", ") || "—" }, { h: "Open findings", r: (a: any) => a.open_findings },
              { h: "Active alerts", r: (a: any) => a.active_alerts }, { h: "Data", r: (a: any) => <Label v={a.data_label} /> }]} />
          )}</Async>
          <More q={q} onMore={(c) => setF({ ...f, cursor: c })} />
        </div>
        {sel && <aside className="card" aria-label="Asset detail"><Async q={detail}>{(a) => (
          <>
            <h2>{a.name}</h2>
            <KV items={[["Owner", a.owner], ["Environment", a.environment], ["Lifecycle", a.lifecycle], ["Source", a.provenance?.source], ["Updated", when(a.updated_at)]]} />
            <p><a href={`#/graph/${encodeURIComponent(`Asset:${a.id}`)}`}>Open in graph explorer</a></p>
            <h3>Software components</h3>
            {a.components.length ? <ul>{a.components.map((c: any) => <li key={c.id}>{c.name} {c.component_version} <span className="muted">({c.vendor ?? "vendor unknown"})</span></li>)}</ul> : <p className="muted">None recorded.</p>}
            <h3>Risk assessments</h3>
            {a.risk.length ? a.risk.map((r: any) => <p key={r.id}><strong>{r.score ?? "no score"}</strong> <span className="muted">coverage {num(r.coverage * 100, 0)}%, uncertainty {r.uncertainty}</span><br />{r.explanation}</p>) : <p className="muted">No assessment on record for this asset.</p>}
          </>
        )}</Async></aside>}
      </div>
      {nh.data && <div className="card" data-testid="non-human-identities">
        <h3>Non-human identities</h3>
        {nh.data.inventory_identities.complete !== true ? <p role="status">Not listed: {nh.data.inventory_identities.reason}</p>
          : nh.data.inventory_identities.total === 0 ? <p className="state">The inventory holds no service or agent identity.</p>
          : <><p className="small">{nh.data.inventory_identities.owner_stated} of {nh.data.inventory_identities.total} service and agent identities state an owner.</p>
            <Table caption="Service and agent identities" rows={nh.data.inventory_identities.items} cols={[
              { h: "Identity", r: (i: any) => <><code>{i.external_id}</code>{i.display_name && <><br /><span className="muted">{i.display_name}</span></>}</> },
              { h: "Kind", r: (i: any) => i.kind }, { h: "Status", r: (i: any) => i.status },
              { h: "Owner", r: (i: any) => owner(i.owner) },
              { h: "Authorized assets", r: (i: any) => i.authorized_assets },
              { h: "AI agents that name it", r: (i: any) => i.ai_agents.join(", ") || "—" }]} /></>}
        {nh.data.ai_agents.complete === true && nh.data.ai_agents.total > 0 &&
          <Table caption="AI agents and their stated owners" rows={nh.data.ai_agents.items} cols={[
            { h: "AI agent", r: (a: any) => <>{a.name} <code>{a.external_id}</code></> }, { h: "Status", r: (a: any) => a.status },
            { h: "Approval", r: (a: any) => a.approval_state }, { h: "Owner", r: (a: any) => owner(a.owner) }]} />}
        {nh.data.ai_agents.complete !== true && <p role="status">AI agents not listed: {nh.data.ai_agents.reason}</p>}
        <p className="small">Machine credentials registered here: {nh.data.machine_credentials.complete === true
          ? `${nh.data.machine_credentials.total} (${nh.data.machine_credentials.active} not revoked)` : "not counted"}. <a href="#/ai">AI activity</a> lists them.</p>
        <p className="muted small">{nh.data.caution}</p>
      </div>}
      {dc.data && <div className="card" data-testid="device-compliance">
        <h3>Device compliance export</h3>
        {dc.data.state === "no_export_imported" ? <p className="state">No device compliance export has been imported. An operator supplies one through the API in the format <code>{dc.data.format}</code>.</p>
          : <><p className="small">Export of {when(dc.data.export.exported_at)} from {dc.data.export.source} ({dc.data.export.age_days} days old): {dc.data.totals.not_compliant} of {dc.data.totals.devices} devices stated not compliant; {dc.data.totals.stated_not_encrypted} stated not encrypted; {dc.data.totals.check_in_older_than_period} with a last check-in more than {dc.data.stale_days} days before the export.</p>
            {dc.data.devices.length > 0 && <Table caption="Devices the export gives a reason to look at" rows={dc.data.devices.map((d: any) => ({ ...d, id: d.device_ref }))} cols={[
              { h: "Device", r: (d: any) => <code>{d.device_ref}</code> }, { h: "Platform", r: (d: any) => <>{d.platform} <span className="muted">{d.os_version ?? ""}</span></> },
              { h: "Compliant, as stated", r: (d: any) => d.compliant ? "yes" : <span className="tag s-medium">no</span> },
              { h: "Encrypted", r: (d: any) => d.encrypted === null ? <span className="muted">not stated</span> : d.encrypted ? "yes" : <span className="tag s-medium">no</span> },
              { h: "Last check-in", r: (d: any) => d.last_check_in ? when(d.last_check_in) : <span className="muted">not stated</span> }]} />}
            {dc.data.more_devices_than_shown && <p role="status">More devices than shown.</p>}</>}
        <p className="muted small">{dc.data.caution}</p>
      </div>}
      {dr.data && <div className="card" data-testid="component-drift">
        <h3>Components against the approved baseline</h3>
        {dr.data.complete !== true ? <p role="status">Not shown: {dr.data.reason}</p>
          : dr.data.items.length === 0 ? <p className="state">The inventory states no software component for any asset.</p>
          : <><p className="small">{dr.data.totals.drifted} of {dr.data.totals.assets} assets differ from their baseline; {dr.data.totals.no_baseline} have no approved baseline.</p>
            <Table caption="Component drift per asset" rows={dr.data.items.map((i: any) => ({ ...i, id: i.asset.id }))} cols={[
              { h: "Asset", r: (i: any) => i.asset.name },
              { h: "Components now", r: (i: any) => i.components_now ?? "not read" },
              { h: "Against the baseline", r: (i: any) => i.state === "matches_baseline" ? driftSaid[i.state] : <><span className="tag s-medium">{driftSaid[i.state]}</span>{i.differences && <><br /><span className="muted">{i.differences.counts.added} added, {i.differences.counts.removed} removed, {i.differences.counts.version_changed} at another version</span></>}</> },
              { h: "Baseline", r: (i: any) => <>{i.baseline ? <span className="muted">approved {when(i.baseline.approved_at)} </span> : null}{canReviewAccess && i.components_now > 0 && i.state !== "matches_baseline" ? <button disabled={dact.busy} aria-label={`Approve what ${i.asset.name} states now as its baseline`} onClick={() => approveBaseline(i)}>Approve as baseline</button> : null}</> }]} /></>}
        <p className="muted small">{dr.data.caution}</p>
      </div>}
      {fw.data && <div className="card" data-testid="firewall-exports">
        <h3>Firewall rule exports</h3>
        {fw.data.complete !== true ? <p role="status">Not shown: {fw.data.reason}</p>
          : fw.data.items.length === 0 ? <p className="state">No rule export has been imported. An operator supplies one through the API in the format <code>{fw.data.format}</code>.</p>
          : <Table caption="Newest rule export against the approved one" rows={fw.data.items.map((i: any) => ({ ...i, id: i.asset.id }))} cols={[
              { h: "Asset", r: (i: any) => i.asset.name },
              { h: "Newest export", r: (i: any) => <>{i.newest_export.rules} rules<br /><span className="muted">{when(i.newest_export.imported_at)}</span></> },
              { h: "Against the approved export", r: (i: any) => i.state === "differs_from_approved" || i.state === "no_approved_export" ? <><span className="tag s-medium">{fwSaid[i.state]}</span>{i.differences && <><br /><span className="muted">{i.differences.counts.added} added, {i.differences.counts.removed} removed, {i.differences.counts.changed} changed{i.differences.order_of_shared_rules_differs ? "; order differs" : ""}</span></>}</> : fwSaid[i.state] },
              { h: "Approve", r: (i: any) => canReviewAccess && i.approved_export?.id !== i.newest_export.id && i.newest_export.imported_by !== _.me.user.id ? <button disabled={dact.busy} aria-label={`Approve the newest export of ${i.asset.name}`} onClick={() => approveExport(i)}>Approve newest</button> : <span className="muted">{i.approved_export?.id === i.newest_export.id ? "approved" : "needs another reviewer"}</span> }]} />}
        {dact.status}
        <p className="muted small">{fw.data.caution}</p>
      </div>}
      {ar.data && <div className="card" data-testid="access-review">
        <h3>Access review</h3>
        {ar.data.complete !== true ? <p role="status">Not shown: {ar.data.reason}</p>
          : ar.data.items.length === 0 ? <p className="state">The inventory states no authorization of an identity for an asset.</p>
          : <><p className="small">{ar.data.totals.never_reviewed} of {ar.data.totals.authorizations} stated authorizations have never been reviewed; {ar.data.totals.flagged_for_removal_and_still_stated} are flagged for removal and still stated.</p>
            <Table caption="Stated authorizations and their newest review" rows={ar.data.items.map((i: any) => ({ ...i, id: `${i.identity.id}:${i.asset.id}` }))} cols={[
              { h: "Identity", r: (i: any) => <><code>{i.identity.external_id}</code> <span className="muted">{i.identity.kind}</span>{i.identity_not_active && <> <span className="tag s-medium">status {i.identity.status}</span></>}</> },
              { h: "Authorized for", r: (i: any) => i.asset.name },
              { h: "Review", r: (i: any) => i.state === "kept_within_period" ? accessSaid[i.state] : <span className="tag s-medium">{accessSaid[i.state]}</span> },
              { h: "Decide", r: (i: any) => canReviewAccess ? <span className="actions"><button disabled={aact.busy} aria-label={`Keep ${i.identity.external_id} on ${i.asset.name}`} onClick={() => decideAccess(i, "keep")}>Keep</button><button disabled={aact.busy} aria-label={`Flag ${i.identity.external_id} on ${i.asset.name} for removal`} onClick={() => decideAccess(i, "flag_for_removal")}>Flag for removal</button></span> : <span className="muted">needs a reviewer</span> }]} /></>}
        {aact.status}
        <p className="muted small">{ar.data.caution}</p>
      </div>}
      {cont.data && <div className="card" data-testid="continuity">
        <h3>Service continuity</h3>
        {cont.data.complete !== true ? <p role="status">Not shown: {cont.data.reason}</p>
          : cont.data.services.length === 0 ? <p className="state">No business service is declared in the inventory.</p>
          : <><p className="small">{cont.data.totals.both_objectives_stated} of {cont.data.totals.services} services state both objectives; {cont.data.totals.exercise_within_period} have an exercise recorded in the last {cont.data.within_days} days.</p>
            <Table caption="Recovery objectives and exercises per service" rows={cont.data.services.map((s: any) => ({ ...s, id: s.service.id }))} cols={[
              { h: "Service", r: (s: any) => s.service.name },
              { h: "Recovery time objective", r: (s: any) => mins(s.objectives.rto_minutes) }, { h: "Recovery point objective", r: (s: any) => mins(s.objectives.rpo_minutes) },
              { h: "Depends on a longer stated recovery time", r: (s: any) => s.dependencies_with_longer_stated_rto.length ? s.dependencies_with_longer_stated_rto.map((c: any) => `${c.depends_on} (${c.its_stated_rto_minutes} min)`).join(", ") : "—" },
              { h: "Last exercise", r: (s: any) => s.last_exercise ? <>{s.last_exercise.kind.replace(/_/g, " ")}, {s.last_exercise.held_on}{s.exercise === "older_than_period" && <span className="muted"> (older than {cont.data.within_days} days)</span>}<br />
                <span className="muted">recovery time: {result[s.last_exercise.recovery_time.result]}; data loss: {result[s.last_exercise.data_loss.result]}</span></> : <span className="tag s-medium">none recorded</span> }]} /></>}
        {cact.status}
        {canRecord && cont.data.complete === true && cont.data.services.length > 0 && <form onSubmit={record} className="filters" aria-label="Record an exercise">
          <label>Service<select value={ex.service_id} onChange={(e) => setEx({ ...ex, service_id: e.target.value })} required><option value="">Choose</option>{cont.data.services.map((s: any) => <option key={s.service.id} value={s.service.id}>{s.service.name}</option>)}</select></label>
          <label>Kind<select value={ex.kind} onChange={(e) => setEx({ ...ex, kind: e.target.value })}><option value="tabletop">tabletop</option><option value="restore_test">restore test</option><option value="failover_test">failover test</option></select></label>
          <label>Held on<input type="date" value={ex.held_on} onChange={(e) => setEx({ ...ex, held_on: e.target.value })} required /></label>
          <label>Scenario<input value={ex.scenario} onChange={(e) => setEx({ ...ex, scenario: e.target.value })} maxLength={500} required /></label>
          <label>Recovery minutes<input type="number" min={0} value={ex.recovery_minutes} onChange={(e) => setEx({ ...ex, recovery_minutes: e.target.value })} /></label>
          <label>Data loss minutes<input type="number" min={0} value={ex.data_loss_minutes} onChange={(e) => setEx({ ...ex, data_loss_minutes: e.target.value })} /></label>
          <button disabled={cact.busy}>Record exercise</button>
        </form>}
        <p className="muted small">{cont.data.caution}</p>
      </div>}
      {bk.data && <div className="card" data-testid="backups">
        <h3>Backup records and restore tests</h3>
        {bk.data.complete !== true ? <p role="status">Not shown: {bk.data.reason}</p>
          : bk.data.services.length === 0 ? <p className="state">No business service is declared in the inventory.</p>
          : <><p className="small">{bk.data.totals.with_a_backup_record} of {bk.data.totals.services} services have a backup record; {bk.data.totals.with_a_restore_test} have a restore test recorded.</p>
            <Table caption="Backup records and restore tests per service" rows={bk.data.services.map((s: any) => ({ ...s, id: s.service.id }))} cols={[
              { h: "Service", r: (s: any) => s.service.name },
              { h: "Latest backup record", r: (s: any) => s.latest_backup ? <>{s.latest_backup.label}<br /><span className="muted">{when(s.latest_backup.taken_at)}; digest {s.latest_backup.digest.replace(/_/g, " ")}; encryption {s.latest_backup.encrypted.replace(/_/g, " ")}</span></> : <span className="tag s-medium">none recorded</span> },
              { h: "Against the objective", r: (s: any) => backupSaid[s.backup_against_recovery_point_objective] },
              { h: "Restore test", r: (s: any) => s.restore_test.state === "recorded" ? <>{s.restore_test.held_on}<br /><span className="muted">{copySaid[s.restore_test.evidence.state]}</span></> : <span className="tag s-medium">none recorded</span> }]} /></>}
        {bact.status}
        {canRecord && bk.data.complete === true && bk.data.services.length > 0 && <form onSubmit={recordBackup} className="filters" aria-label="Record a backup">
          <label>Backed-up service<select value={bf.service_id} onChange={(e) => setBf({ ...bf, service_id: e.target.value })} required><option value="">Choose</option>{bk.data.services.map((s: any) => <option key={s.service.id} value={s.service.id}>{s.service.name}</option>)}</select></label>
          <label>Taken at<input type="datetime-local" value={bf.taken_at} onChange={(e) => setBf({ ...bf, taken_at: e.target.value })} required /></label>
          <label>What was backed up<input value={bf.label} onChange={(e) => setBf({ ...bf, label: e.target.value })} maxLength={200} required /></label>
          <button disabled={bact.busy}>Record backup</button>
        </form>}
        <p className="muted small">{bk.data.caution}</p>
      </div>}
    </Page>
  );
}

export function Findings(_: P) {
  const [f, setF] = useSession("findings", { status: "", cursor: "" });
  const q = useFetch(`/findings${qs(f)}`);
  const by = useFetch("/exposure/services");
  const patch = useFetch("/patch-reviews");
  const scans = useFetch("/code-scans");
  const lab = useFetch("/lab-assessments");
  const fc = useFetch("/file-classifications");
  const prov = useFetch("/supply-chain/components");
  const provSaid: Record<string, string> = { attested: "a signed statement names this hash", no_statement_for_this_hash: "no signed statement names this hash", no_hash_stated: "no hash stated", hashes_differ_between_assets: "assets state different hashes", signer_revoked: "named only by a statement whose signer key is revoked" };
  const sact = useAction();
  const [repo, setRepo] = useState("");
  const sendSarif = (e: FormEvent<HTMLFormElement>) => { e.preventDefault(); const file = (e.currentTarget.elements.namedItem("sarif") as HTMLInputElement).files?.[0]; if (!file) return;
    sact.run(async () => { await api("/imports/sarif", { method: "POST", body: { repository: repo, content: await file.text() } }); scans.reload(); }); };
  const act = useAction();
  const canPlan = ["analyst", "tenant_admin"].includes(_.me.user.role);
  const draft = (key: string) => act.run(async () => { const r = await api("/patch-reviews/drafts", { method: "POST", body: { key } }); window.location.hash = `#/plans/${r.plan.id}`; });
  const cell = (d: any) => <>{d.open} open{d.kev_listed_open > 0 && <> · <span className="tag s-high">{d.kev_listed_open} KEV flag</span></>}{d.candidate > 0 && <span className="muted"> · {d.candidate} candidate</span>}</>;
  return (
    <Page title="Exposure queue" sub="Inventory components matched to advisories. Candidate matches are unverified and need review.">
      {by.data && <div className="card" data-testid="exposure-by-service">
        <h3>By service</h3>
        {by.data.complete !== true ? <p role="status">Not summarised: {by.data.reason}</p>
          : by.data.services.length === 0 ? <p className="state">No business service is declared in the inventory, so there is nothing to sum up by service.</p>
          : <Table caption="Open findings per business service" rows={by.data.services.map((s: any) => ({ ...s, id: s.service.id }))} cols={[
            { h: "Service", r: (s: any) => <>{s.service.name}{s.service.criticality != null && <span className="muted"> · criticality {s.service.criticality}</span>}</> },
            { h: "On its own assets", r: (s: any) => <>{cell(s.direct)}<br /><span className="muted">{s.assets.direct} assets{s.direct.internet_exposed_assets_with_open > 0 && `, ${s.direct.internet_exposed_assets_with_open} internet-exposed with an open finding`}</span></> },
            { h: "Through declared dependencies", r: (s: any) => <>{cell(s.through_dependencies)}<br /><span className="muted">{s.assets.through_dependencies} assets</span></> },
            { h: "Highest score", r: (s: any) => s.direct.highest_score ? <>{num(s.direct.highest_score.value)} <code>{s.direct.highest_score.vulnerability}</code></> : <span className="muted">no score</span> }]} />}
        {by.data.complete === true && by.data.not_in_any_service.assets > 0 && <p className="small">{by.data.not_in_any_service.assets} assets belong to no declared service; their {by.data.not_in_any_service.open_findings ?? "many"} open findings are in no row above.</p>}
        <p className="muted small">{by.data.caution} Sorted for reading (known-exploited first), not ranked by risk. The score is a heuristic, not a probability.</p>
      </div>}
      {patch.data && <div className="card" data-testid="patch-review-queue">
        <h3>Patch review queue</h3>
        {patch.data.complete !== true ? <p role="status">No queue: {patch.data.reason}</p>
          : patch.data.items.length === 0 ? <p className="state">No open finding, so nothing to review for patching.</p>
          : <Table caption="Software with open findings" rows={patch.data.items.map((i: any) => ({ ...i, id: i.key }))} cols={[
            { h: "Software", r: (i: any) => <>{i.software}{i.purl && <><br /><code className="small">{i.purl}</code></>}</> },
            { h: "Vulnerabilities", r: (i: any) => <>{i.vulnerabilities.listed.slice(0, 3).map((v: any) => <span key={v.id}><code>{v.id}</code>{v.kev_listed && <> <span className="tag s-high">KEV flag</span></>} </span>)}{i.vulnerabilities.total > 3 && <span className="muted">and {i.vulnerabilities.total - 3} more</span>}</> },
            { h: "Assets", r: (i: any) => <>{i.assets.total}{i.assets.internet_exposed > 0 && <span className="muted"> · {i.assets.internet_exposed} internet-exposed</span>}<br /><span className="muted">{i.services_on_these_assets.listed.slice(0, 3).join(", ") || "no declared service"}</span></> },
            { h: "Highest score", r: (i: any) => i.highest_score == null ? <span className="muted">no score</span> : num(i.highest_score) },
            { h: "Review", r: (i: any) => i.reviews_already_open.length > 0 ? <a href={`#/plans/${i.reviews_already_open[0].plan_id}`}>open plan ({String(i.reviews_already_open[0].state).toLowerCase().replace(/_/g, " ")})</a>
              : canPlan ? <button disabled={act.busy} onClick={() => draft(i.key)}>Draft review plan</button> : <span className="muted">none drafted</span> }]} />}
        {act.status}
        <p className="muted small">{patch.data.caution}</p>
      </div>}
      {prov.data && <div className="card" data-testid="dependency-provenance">
        <h3>Dependencies and signed provenance</h3>
        {prov.data.complete !== true ? <p role="status">Not summarised: {prov.data.reason}</p>
          : prov.data.groups.length === 0 ? <p className="state">The inventory states no software component.</p>
          : <><p className="small">{prov.data.packages} packages across {prov.data.components} component records: {prov.data.totals.attested} named by a signed statement, {prov.data.totals.no_hash_stated} state no hash, {prov.data.totals.hashes_differ_between_assets} state different hashes on different assets.</p>
            <Table caption="Packages and their provenance" rows={prov.data.groups.slice(0, 25).map((g: any, n: number) => ({ ...g, id: `${n}` }))} cols={[
              { h: "Package", r: (g: any) => <code className="small">{g.package}</code> }, { h: "Assets", r: (g: any) => g.assets },
              { h: "Stated SHA-256", r: (g: any) => g.stated_sha256.length ? g.stated_sha256.map((h: string) => <code key={h} title={h}>{short(h, 12)} </code>) : <span className="muted">none</span> },
              { h: "Provenance", r: (g: any) => g.provenance === "attested" ? <>{provSaid[g.provenance]}<br /><span className="muted">signed with: {g.statement.signer}</span></> : <span className="tag s-medium">{provSaid[g.provenance]}</span> }]} />
            {prov.data.groups.length > 25 && <p className="small">Showing 25 of {prov.data.packages} packages, those that need a look first.</p>}</>}
        <p className="muted small">{prov.data.caution}</p>
      </div>}
      {lab.data && <div className="card" data-testid="lab-assessments">
        <h3>Authorized lab assessment reports</h3>
        {lab.data.complete !== true ? <p role="status">Not shown: {lab.data.reason}</p>
          : lab.data.items.length === 0 ? <p className="state">No lab assessment report has been imported. An operator supplies one through the API in the format <code>{lab.data.format}</code>.</p>
          : <Table caption="Newest lab report per asset" rows={lab.data.items.map((i: any) => ({ ...i, id: i.asset.id }))} cols={[
              { h: "Asset", r: (i: any) => i.asset.name },
              { h: "Newest report", r: (i: any) => <>{i.newest_report.kind.replace(/_/g, " ")} by {i.newest_report.tool}<br /><span className="muted">{when(i.newest_report.assessed_at)}; {i.newest_report.target_environment} target; authorization as stated: {i.newest_report.authorization_reference}</span></> },
              { h: "Findings as reported", r: (i: any) => ["critical", "high", "medium", "low", "info"].map((s) => `${i.findings_by_severity[s]} ${s}`).join(", ") },
              { h: "Against the report before", r: (i: any) => i.against_the_report_before ? <>{i.against_the_report_before.newly_reported} newly reported, {i.against_the_report_before.still_reported} still reported, {i.against_the_report_before.no_longer_reported} no longer reported{i.against_the_report_before.same_tool_and_kind ? "" : " (another tool or kind)"}</> : <span className="muted">no earlier report</span> }]} />}
        <p className="muted small">{lab.data.caution}</p>
      </div>}
      {fc.data && <div className="card" data-testid="file-classifications">
        <h3>Vendor file classifications</h3>
        {fc.data.vendors.length === 0 ? <p className="state">{fc.data.complete === null ? `Not shown: ${fc.data.reason}` : <>No classification export has been imported. An operator supplies one through the API in the format <code>{fc.data.format}</code>.</>}</p>
          : fc.data.vendors.map((v: any) => <div key={v.vendor}>
            <p className="small"><strong>{v.vendor}</strong>, export of {when(v.export.exported_at)} ({v.export.age_days} days old): {v.verdicts.malicious} malicious, {v.verdicts.suspicious} suspicious, {v.verdicts.clean} clean, {v.verdicts.unknown} unknown.</p>
            {v.matches.length === 0 ? <p className="state">No component states a hash this export classifies as malicious or suspicious. A hash without a verdict is not clean.</p>
              : <Table caption={`Stated component hashes classified by ${v.vendor}`} rows={v.matches.map((m: any, n: number) => ({ ...m, id: `${n}` }))} cols={[
                  { h: "Component", r: (m: any) => <>{m.component} <span className="muted">{m.version}</span></> }, { h: "Asset", r: (m: any) => m.asset_name },
                  { h: "Vendor's verdict", r: (m: any) => <><span className="tag s-medium">{m.verdict}</span>{m.family ? <span className="muted"> {m.family}</span> : null}</> },
                  { h: "Stated SHA-256", r: (m: any) => <code title={m.sha256}>{short(m.sha256, 12)}</code> }]} />}
            {v.matches_complete === null && <p role="status">More matches than shown.</p>}
          </div>)}
        <p className="muted small">{fc.data.caution}</p>
      </div>}
      {scans.data && <div className="card" data-testid="code-scans">
        <h3>Static analysis results (imported SARIF files)</h3>
        {scans.data.complete !== true ? <p role="status">Not summarised: {scans.data.reason}</p>
          : scans.data.items.length === 0 ? <p className="state">No SARIF file has been imported. The platform runs no analyser; it shows what an imported file reports.</p>
          : <Table caption="Newest imported scan per repository and tool" rows={scans.data.items.map((i: any) => ({ ...i, id: i.latest_import.id }))} cols={[
            { h: "Repository", r: (i: any) => <>{i.repository}{i.latest_import.commit_ref && <><br /><code className="small">{i.latest_import.commit_ref}</code></>}</> },
            { h: "Tool", r: (i: any) => <>{i.tool}{i.tool_version && <span className="muted"> {i.tool_version}</span>}</> },
            { h: "Reported", r: (i: any) => i.complete !== true ? <span className="muted">not counted: too many results</span> : <>{i.reported} <span className="muted">({i.by_level.error} error, {i.by_level.warning} warning, {i.by_level.note} note{i.suppressed_in_file > 0 && `; ${i.suppressed_in_file} suppressed in the file`})</span></> },
            { h: "Against the import before", r: (i: any) => !i.compared_with_previous ? <span className="muted">first import</span> : i.compared_with_previous.complete !== true ? <span className="muted">not compared</span>
              : `${i.compared_with_previous.new} new, ${i.compared_with_previous.no_longer_reported} no longer reported` },
            { h: "Imported", r: (i: any) => <>{when(i.latest_import.imported_at)}{i.latest_import.classification === "synthetic" && <> <span className="tag">synthetic</span></>}{(i.latest_import.rejected > 0 || i.latest_import.skipped > 0) && <><br /><span className="muted">{i.latest_import.rejected} rejected, {i.latest_import.skipped} skipped</span></>}</> }]} />}
        {sact.status}
        {canPlan && <form onSubmit={sendSarif} className="filters" aria-label="Import a SARIF file">
          <label>Repository name<input value={repo} onChange={(e) => setRepo(e.target.value)} maxLength={200} required /></label>
          <label>SARIF 2.1.0 file<input type="file" name="sarif" accept=".sarif,.json,application/json" required /></label>
          <button disabled={sact.busy}>Import SARIF file</button></form>}
        <p className="muted small">{scans.data.caution}</p>
      </div>}
      <div className="filters"><label>Status<select value={f.status} onChange={(e) => setF({ status: e.target.value, cursor: "" })}>
        <option value="">All</option><option value="open">Open (confirmed match)</option><option value="candidate">Candidate (needs review)</option><option value="resolved">Resolved</option><option value="false_positive">False positive</option></select></label></div>
      <Async paged q={q} empty="No findings. Findings appear when imported software components match an advisory with declared affected versions.">{(d) => (
        <Table caption="Vulnerability findings" rows={d.items} cols={[
          { h: "Vulnerability", r: (x: any) => <><code>{x.vulnerability}</code> <Label v={x.vulnerability_namespace} /> {x.kev_listed && <span className="tag s-high">KEV flag</span>}<br /><span className="muted">{x.vulnerability_title}</span></> },
          { h: "Asset", r: (x: any) => x.asset_name }, { h: "Component", r: (x: any) => `${x.component_name} ${x.component_version ?? ""}` },
          { h: "Status", r: (x: any) => <State v={x.status} /> }, { h: "Match basis", r: (x: any) => <>{x.match_basis}<br /><span className="muted">confidence {num(x.confidence, 2)} · inferred</span></> },
          { h: "Priority", r: (x: any) => x.risk_score ?? <span className="muted">no score</span> },
          { h: "Why", r: (x: any) => <span className="small">{x.risk_explanation ?? "Not assessed yet."}</span>, w: "34%" },
          { h: "Source", r: (x: any) => <>{x.vulnerability_source}<br /><span className="muted">{when(x.source_retrieved_at)}</span></> }]} />
      )}</Async>
      <More q={q} onMore={(c) => setF({ ...f, cursor: c })} />
    </Page>
  );
}

export function Events(_: P) {
  const [f, setF] = useSession("events", { q: "", event_class: "", outcome: "", cursor: "" });
  const q = useFetch(`/events${qs(f)}`);
  const set = (k: string, v: string) => setF({ ...f, [k]: v, cursor: "" });
  return (
    <Page title="Event search" sub="Normalized events (schema 1.0), scoped to this tenant. Ordered by event time.">
      <div className="filters">
        <label>Text<input type="search" value={f.q} onChange={(e) => set("q", e.target.value)} placeholder="full-text" /></label>
        <label>Class<select value={f.event_class} onChange={(e) => set("event_class", e.target.value)}><option value="">All</option>{["authentication", "config_drift", "network", "process", "file", "other"].map((c) => <option key={c}>{c}</option>)}</select></label>
        <label>Outcome<input value={f.outcome} onChange={(e) => set("outcome", e.target.value)} placeholder="e.g. failure" /></label>
      </div>
      <Async paged q={q} empty="No events match these filters.">{(d) => (
        <Table caption="Events" rows={d.items} cols={[
          { h: "Observed (event time)", r: (e: any) => when(e.observed_at) }, { h: "Ingested", r: (e: any) => when(e.ingested_at) },
          { h: "Class", r: (e: any) => e.event_class }, { h: "Outcome", r: (e: any) => e.outcome ?? "—" }, { h: "Severity", r: (e: any) => <Sev v={e.severity} /> },
          { h: "Asset", r: (e: any) => e.asset_name }, { h: "Source", r: (e: any) => e.source },
          { h: "Evidence ref", r: (e: any) => <code>{e.evidence_ref ?? "—"}</code> }, { h: "Data", r: (e: any) => <Label v={e.classification} /> },
          { h: "Hash", r: (e: any) => <code title={e.raw_sha256}>{short(e.raw_sha256)}</code> }]} />
      )}</Async>
      <More q={q} onMore={(c) => setF({ ...f, cursor: c })} />
    </Page>
  );
}

export function Imports({ me }: P) {
  const jobs = useFetch("/imports");
  const quarantine = useFetch("/quarantine");
  const act = useAction();
  const upload = (kind: "assets" | "events") => async (ev: React.ChangeEvent<HTMLInputElement>) => {
    const file = ev.target.files?.[0];
    ev.target.value = "";
    if (!file) return;
    await act.run(async () => {
      const text = await file.text();
      const csv = file.name.toLowerCase().endsWith(".csv");
      const job = await api(`/imports/${kind}`, { method: "POST", raw: text, contentType: csv ? "text/csv" : "application/json" });
      jobs.reload(); quarantine.reload();
      return `Import finished: ${job.accepted} accepted, ${job.duplicates} duplicate, ${job.quarantined} quarantined. Detection and graph update in the background.`;
    });
  };
  const assets = useFetch("/assets?limit=200");
  const aliases = useFetch("/product-aliases");
  const suggestions = useFetch("/product-aliases/suggestions");
  const blank = { match_vendor: "", match_product: "", cpe_vendor: "", cpe_product: "", note: "" };
  const [alias, setAlias] = useState(blank);
  const aliasField = (k: keyof typeof blank, label: string, required = true) => (
    <label>{label}<input value={alias[k]} required={required} maxLength={k === "note" ? 500 : 100} onChange={(e) => setAlias({ ...alias, [k]: e.target.value })} /></label>);
  const addAlias = async (ev: React.FormEvent) => {
    ev.preventDefault();
    await act.run(async () => {
      const r = await api("/product-aliases", { method: "POST", body: { ...alias, match_vendor: alias.match_vendor || null, note: alias.note || null } });
      setAlias(blank); aliases.reload(); suggestions.reload();
      return `Alias added. All findings after re-matching: ${r.finding_matches.open} confirmed, ${r.finding_matches.candidate} candidate; ${r.finding_matches.resolved} closed.`;
    });
  };
  const removeAlias = (id: string) => act.run(async () => {
    const r = await api(`/product-aliases/${id}`, { method: "DELETE" });
    aliases.reload(); suggestions.reload();
    return `Alias removed. ${r.finding_matches.resolved} finding(s) that depended on it were closed.`;
  });
  const resolveQuarantined = (id: string) => act.run(async () => {
    await api(`/quarantine/${id}/resolve`, { method: "POST" });
    quarantine.reload();
    return "Record marked resolved. It stays listed until the retention period for resolved records, if one is set, has passed.";
  });
  const [sbomAsset, setSbomAsset] = useState("");
  const [sbomDigest, setSbomDigest] = useState("");
  const [sensorFormat, setSensorFormat] = useState("suricata-eve");
  const [sensorMap, setSensorMap] = useState("");
  const uploadSensor = async (ev: React.ChangeEvent<HTMLInputElement>) => {
    const file = ev.target.files?.[0];
    ev.target.value = "";
    if (!file) return;
    await act.run(async () => {
      let asset_map: unknown;
      try { asset_map = JSON.parse(sensorMap); } catch { throw new Error("The asset map is not valid JSON."); }
      // The server takes 5,000 lines a request. A longer file is sent in parts, in order, and the parts are
      // added up here; if one fails, the ones before it stay imported and the message says where it stopped.
      const lines = (await file.text()).split(/\r?\n/);
      while (lines.length && !lines[lines.length - 1].trim()) lines.pop();
      if (lines.length > SENSOR_MAX_LINES) throw new Error(`The file has ${lines.length} lines; the console sends at most ${SENSOR_MAX_LINES}. Use scripts/telemetry_import.py for a larger file. Nothing was sent.`);
      const parts: { from: number; text: string }[] = [];
      for (let i = 0, start = 0, chars = 0; i <= lines.length; i++) {
        if (i === lines.length || i - start === SENSOR_PART_LINES || (i > start && chars + lines[i].length > SENSOR_PART_CHARS)) {
          if (i > start) parts.push({ from: start, text: lines.slice(start, i).join("\n") });
          start = i; chars = 0;
        }
        if (i < lines.length) chars += lines[i].length + 1;
      }
      const r: any = { lines: 0, rejected: 0, skipped_total: 0, skipped: {}, rejected_sample: [], import_job: { accepted: 0, duplicates: 0, quarantined: 0 } };
      for (const [n, part] of parts.entries()) {
        let one: any;
        try { one = await api("/imports/telemetry", { method: "POST", body: { format: sensorFormat, content: part.text, asset_map } }); } catch (e: any) {
          jobs.reload(); quarantine.reload();
          throw new Error(`Part ${n + 1} of ${parts.length} (from line ${part.from + 1}) failed: ${e?.message ?? e}. ${n ? `The ${n} part(s) before it were imported (${r.import_job.accepted} stored); ` : ""}nothing after it was sent. Sending the file again is safe: events already stored are counted as such.`);
        }
        r.lines += one.lines; r.rejected += one.rejected; r.skipped_total += one.skipped_total;
        for (const [k, v] of Object.entries(one.skipped)) r.skipped[k] = (r.skipped[k] ?? 0) + (v as number);
        r.rejected_sample.push(...one.rejected_sample.map((x: any) => ({ ...x, line: x.line + part.from })));
        for (const k of ["accepted", "duplicates", "quarantined"]) r.import_job[k] += one.import_job[k];
      }
      if (!parts.length) throw new Error("The file is empty.");
      jobs.reload(); quarantine.reload();
      const sent = parts.length > 1 ? ` Sent in ${parts.length} parts of at most ${SENSOR_PART_LINES} lines, one import job each.` : "";
      const skipped = Object.entries(r.skipped).map(([k, v]) => `${v} ${k}`).join(", ");
      const rejected = r.rejected_sample.slice(0, 5).map((x: any) => `line ${x.line}: ${x.reason}`).join("; ");
      return `Sensor file import finished: ${r.lines} lines, ${r.import_job.accepted} stored, ${r.import_job.duplicates} already stored, ${r.import_job.quarantined} quarantined, ${r.skipped_total} skipped${skipped ? ` (${skipped})` : ""}, ${r.rejected} rejected${rejected ? ` (${rejected}${r.rejected > 5 ? "; …" : ""})` : ""}.${sent}`;
    });
  };
  const uploadSbom = async (ev: React.ChangeEvent<HTMLInputElement>) => {
    const file = ev.target.files?.[0];
    ev.target.value = "";
    if (!file || !sbomAsset) return;
    await act.run(async () => {
      const digest = sbomDigest.trim();
      if (digest && !/^[0-9a-fA-F]{64}$/.test(digest)) throw new Error("The expected SHA-256 must be 64 hexadecimal characters.");
      // The file is sent as it is on disk, so the digest is taken over the same bytes.
      const job = await api(`/imports/sbom?asset=${encodeURIComponent(sbomAsset)}${digest ? `&sha256=${digest}` : ""}`, { method: "POST", raw: file, contentType: "application/json" });
      jobs.reload(); quarantine.reload();
      const i = job.detail.integrity;
      const diff = i.hash_differences ? ` ${i.hash_differences} component hash(es) differ from an earlier record; see the import's details.` : "";
      return `SBOM import finished: ${job.accepted} new or changed, ${job.duplicates} unchanged, ${job.quarantined} quarantined, ${job.detail.components_removed} no longer listed. File digest: ${i.document_digest}. Signature: not verified.${diff} Matching against vulnerability data runs in the background.`;
    });
  };
  const uploadCatalog = async (ev: React.ChangeEvent<HTMLInputElement>) => {
    const file = ev.target.files?.[0];
    ev.target.value = "";
    if (!file) return;
    await act.run(async () => {
      const r = await api("/imports/compliance", { method: "POST", raw: await file.text() });
      const n = (k: "controls" | "obligations") => `${r[k].created} new, ${r[k].unchanged} unchanged, ${r[k].conflict} conflicting`;
      return `Catalog import finished: controls ${n("controls")}; obligations ${n("obligations")}; ${r.mappings_created} draft mapping(s).${r.problems.length ? ` Problems: ${r.problems.join(" | ")}` : ""}`;
    });
  };
  return (
    <Page title="Imports" sub="Validated import of inventory and normalized events. The tenant is taken from your session, never from the file.">
      {canWrite(me) ? (
        <div className="cards two">
          <label className="card">Inventory bundle (JSON) or assets (CSV)<input type="file" accept=".json,.csv" onChange={upload("assets")} disabled={act.busy} /><span className="muted">See fixtures/synthetic/demo_a_inventory.json for the format.</span></label>
          <label className="card">Events (JSON: {"{ \"events\": [...] }"})<input type="file" accept=".json" onChange={upload("events")} disabled={act.busy} /><span className="muted">Events for unknown assets or other tenants are quarantined.</span></label>
          <div className="card">
            <label>SBOM for asset<select value={sbomAsset} onChange={(e) => setSbomAsset(e.target.value)}><option value="">Choose an asset…</option>{assets.data?.items.map((a: any) => <option key={a.id} value={a.external_id}>{a.name} ({a.external_id})</option>)}</select></label>
            <label>Expected SHA-256 of the file (optional)<input value={sbomDigest} onChange={(e) => setSbomDigest(e.target.value)} placeholder="64 hexadecimal characters" maxLength={64} /></label>
            <label>CycloneDX or SPDX file (JSON)<input type="file" accept=".json" onChange={uploadSbom} disabled={act.busy || !sbomAsset} /></label>
            <span className="muted">Replaces the component list an earlier SBOM recorded for this asset. Entries with an invalid package URL or a malformed hash are quarantined. With an expected SHA-256, a file that does not match is refused. A matching digest shows the file is unchanged since the digest was made, not who made it; signatures are not checked.</span>
          </div>
          <div className="card">
            <label>Sensor file format<select value={sensorFormat} onChange={(e) => setSensorFormat(e.target.value)}>
              <option value="suricata-eve">Suricata eve.json (alerts)</option><option value="zeek-notice">Zeek notice.log (JSON)</option><option value="wazuh-alerts">Wazuh alerts.json</option>
            </select></label>
            <label>Asset map (JSON)<textarea value={sensorMap} onChange={(e) => setSensorMap(e.target.value)} rows={3} placeholder={'{"10.20.0.11": "demo-web-01"}'} /></label>
            <label>Exported sensor file<input type="file" onChange={uploadSensor} disabled={act.busy || !sensorMap.trim()} /></label>
            <span className="muted">The map says which address or agent name is which of your assets; a record with no mapped asset is rejected and nothing is guessed. Payloads and raw log lines are not stored. A file over 5,000 lines is sent in parts (up to 100,000 lines here; larger with the script). Parsers are tested on synthetic files only.</span>
          </div>
          <label className="card">Control catalog (JSON)<input type="file" accept=".json" onChange={uploadCatalog} disabled={act.busy} /><span className="muted">Controls and obligations of one catalog version. See fixtures/synthetic/demo_compliance.json. Imported mappings are drafts until reviewed.</span></label>
        </div>
      ) : <div className="banner">Your role ({me.user.role}) can view imports but not start them.</div>}
      {act.status}
      <h2>Import jobs</h2>
      <Async q={jobs} empty="No imports yet.">{(d) => (
        <Table caption="Import jobs" rows={d.items} cols={[
          { h: "Started", r: (j: any) => when(j.created_at) }, { h: "Kind", r: (j: any) => j.kind }, { h: "Status", r: (j: any) => <State v={j.status} /> },
          { h: "Total", r: (j: any) => j.total }, { h: "Accepted", r: (j: any) => j.accepted }, { h: "Duplicates", r: (j: any) => j.duplicates }, { h: "Quarantined", r: (j: any) => j.quarantined }]} />
      )}</Async>
      <h2>Quarantine</h2>
      <Async q={quarantine} empty="Nothing in quarantine.">{(d) => (
        <Table caption="Quarantined records" rows={d.items} cols={[
          { h: "When", r: (x: any) => when(x.created_at) }, { h: "Kind", r: (x: any) => x.kind }, { h: "Reason", r: (x: any) => x.reason }, { h: "Record hash", r: (x: any) => <code>{short(x.raw_sha256, 12)}</code> },
          { h: "Status", r: (x: any) => (x.resolved ? "resolved" : canWrite(me) ? <button type="button" disabled={act.busy} aria-label={`Mark quarantined record ${short(x.raw_sha256, 12)} resolved`} onClick={() => resolveQuarantined(x.id)}>Mark resolved</button> : "open") }]} />
      )}</Async>
      <h2>Product aliases</h2>
      <p className="muted">Vulnerability data names software by CPE vendor and product (for example <code>apache</code> / <code>http_server</code>). An alias states that a name in your inventory is that software. Findings that rely on an alias say so and carry lower confidence than a direct match.</p>
      {canWrite(me) && (
        <form className="card form" onSubmit={addAlias}>
          {aliasField("match_vendor", "Inventory vendor (optional)", false)}
          {aliasField("match_product", "Inventory product or name")}
          {aliasField("cpe_vendor", "CPE vendor")}
          {aliasField("cpe_product", "CPE product")}
          {aliasField("note", "Reason (optional)", false)}
          <button type="submit" disabled={act.busy}>Add alias</button>
        </form>
      )}
      <Async q={suggestions} empty={suggestions.data?.truncated ? "No suggestion among the names considered. The inventory has more names than one request reads, so this is not \"none\"." : "No suggestions: no inventory name resembles a product in the loaded advisories."}>{(d) => (
        <>
          <Table caption="Suggested aliases" rows={d.items.map((x: any) => ({ ...x, id: `${x.match_vendor}/${x.match_product}/${x.cpe_vendor}/${x.cpe_product}` }))} cols={[
            { h: "Inventory name", r: (x: any) => `${x.match_vendor ? `${x.match_vendor} / ` : ""}${x.match_product}` },
            { h: "Looks like (CPE)", r: (x: any) => <code>{x.cpe_vendor} / {x.cpe_product}</code> },
            { h: "Why", r: (x: any) => `${x.basis.replace(/_/g, " ")}${x.ambiguous ? " · several vendors publish this name" : ""}` },
            { h: "Components", r: (x: any) => x.components }, { h: "Advisories loaded", r: (x: any) => x.advisories_loaded },
            { h: "", r: (x: any) => (canWrite(me) ? <button type="button" aria-label={`Fill in alias ${x.match_product} as ${x.cpe_vendor} ${x.cpe_product}`} onClick={() => setAlias({ match_vendor: x.match_vendor ?? "", match_product: x.match_product, cpe_vendor: x.cpe_vendor, cpe_product: x.cpe_product, note: `suggested: ${x.basis.replace(/_/g, " ")}` })}>Fill in form</button> : null) }]} />
          <p className="muted small">{d.note}{d.truncated ? " The list is cut short; add aliases and reload to see more." : ""}</p>
        </>
      )}</Async>
      <Async q={aliases} empty="No aliases. Components are matched by the names in the inventory only.">{(d) => (
        <Table caption="Product aliases" rows={d.items} cols={[
          { h: "Inventory name", r: (a: any) => `${a.match_vendor ? `${a.match_vendor} / ` : ""}${a.match_product}` },
          { h: "Treated as (CPE)", r: (a: any) => <code>{a.cpe_vendor} / {a.cpe_product}</code> },
          { h: "In loaded vulnerability data", r: (a: any) => (a.known_in_reference_data ? "yes" : "no advisory names this product yet") },
          { h: "Reason", r: (a: any) => a.note ?? "—" }, { h: "Added", r: (a: any) => when(a.created_at) },
          { h: "", r: (a: any) => (canWrite(me) ? <button type="button" onClick={() => removeAlias(a.id)} disabled={act.busy} aria-label={`Remove alias for ${a.match_product}`}>Remove</button> : null) }]} />
      )}</Async>
    </Page>
  );
}
