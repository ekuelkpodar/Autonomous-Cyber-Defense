import { FormEvent, useState } from "react";
import type { Me } from "./App";
import { api, download, qs } from "./api";
import { Async, KV, Label, More, Page, Sev, State, Table, num, short, useAction, useFetch, useSession, when } from "./ui";

type P = { me: Me; arg?: string };
const isAnalyst = (me: Me) => ["analyst", "tenant_admin"].includes(me.user.role);
const isApprover = (me: Me) => ["approver", "tenant_admin"].includes(me.user.role);

export function Alerts({ me }: P) {
  const [f, setF] = useSession("alerts", { status: "", severity: "", cursor: "" });
  const [sel, setSel] = useState<string | null>(null);
  const [picked, setPicked] = useState<string[]>([]);
  const [proposalsKey, setProposalsKey] = useState(0);
  const q = useFetch(`/alerts${qs(f)}`);
  const detail = useFetch(sel ? `/alerts/${sel}` : null);
  const cross = useFetch("/alerts/cross-source");
  const quality = useFetch("/detection-rules/evaluation");
  const act = useAction();
  const triage = (a: any, body: object) => act.run(async () => { await api(`/alerts/${a.id}`, { method: "PATCH", body: { ...body, expected_version: a.version } }); q.reload(); detail.reload(); quality.reload(); return "Alert updated."; });
  const share = (r: any) => r.true_positive_share === null ? "—" : `${Math.round(r.true_positive_share * 100)}% (95% interval ${Math.round(r.true_positive_share_interval_95[0] * 100)}–${Math.round(r.true_positive_share_interval_95[1] * 100)}%)${r.sufficient === false ? " — too few judged to act on" : ""}`;
  const open = (ev: FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    const fd = new FormData(ev.currentTarget);
    act.run(async () => {
      const inc = await api("/incidents", { method: "POST", body: { title: fd.get("title"), severity: fd.get("severity"), alert_ids: picked } });
      window.location.hash = `#/incidents/${inc.id}`;
    });
  };
  return (
    <Page title="Alert triage" sub="Deduplicated alerts from deterministic rules, with the reasons each one fired.">
      <div className="filters">
        <label>Status<select value={f.status} onChange={(e) => setF({ ...f, status: e.target.value, cursor: "" })}><option value="">All</option><option>open</option><option>acknowledged</option><option>closed</option></select></label>
        <label>Severity<select value={f.severity} onChange={(e) => setF({ ...f, severity: e.target.value, cursor: "" })}><option value="">All</option><option>critical</option><option>high</option><option>medium</option><option>low</option></select></label>
      </div>
      {act.status}
      <div className="split">
        <div>
          <Async paged q={q} empty="No alerts match. Alerts are created when imported events or findings satisfy a detection rule.">{(d) => (
            <Table caption="Alerts" rows={d.items} selected={sel} onRow={(a: any) => setSel(a.id)} cols={[
              { h: "Select", r: (a: any) => <input type="checkbox" aria-label={`Select alert ${a.title}`} checked={picked.includes(a.id)} disabled={!!a.incident_id || !isAnalyst(me)}
                  onClick={(e) => e.stopPropagation()} onChange={(e) => setPicked(e.target.checked ? [...picked, a.id] : picked.filter((x) => x !== a.id))} /> },
              { h: "Priority", r: (a: any) => a.priority ?? <span className="muted">n/a</span> }, { h: "Severity", r: (a: any) => <Sev v={a.severity} /> },
              { h: "Alert", r: (a: any) => <>{a.title} {a.kev_escalation && <span className="tag s-high">KEV flag</span>}<br /><span className="muted">{a.rule_id}@{a.rule_version}</span></> },
              { h: "Asset", r: (a: any) => a.asset_name }, { h: "Events", r: (a: any) => a.event_count }, { h: "Status", r: (a: any) => <State v={a.status} /> },
              { h: "Incident", r: (a: any) => a.incident_id ? <a href={`#/incidents/${a.incident_id}`} onClick={(e) => e.stopPropagation()}>open case</a> : "—" },
              { h: "Created", r: (a: any) => when(a.created_at) }]} />
          )}</Async>
          <More q={q} onMore={(c) => setF({ ...f, cursor: c })} />
          {isAnalyst(me) && picked.length > 0 && (
            <form className="card inline" onSubmit={open}>
              <strong>Open incident from {picked.length} alert(s)</strong>
              <label>Title<input name="title" required minLength={3} defaultValue="Investigation" /></label>
              <label>Severity<select name="severity" defaultValue="medium"><option>low</option><option>medium</option><option>high</option><option>critical</option></select></label>
              <button className="primary" disabled={act.busy}>Open incident</button>
            </form>
          )}
        </div>
        {sel && <aside className="card" aria-label="Alert detail"><Async q={detail}>{(a) => (
          <>
            <h2>{a.title}</h2>
            <p><Sev v={a.severity} /> <State v={a.status} /> <Label v="inferred" /> {a.disposition && <State v={a.disposition} />}</p>
            <h3>Why this fired</h3><ul>{a.reasons.map((r: string) => <li key={r}>{r}</li>)}</ul>
            <h3>Priority</h3><p className="small">{a.priority_detail?.explanation ?? "Not scored."}</p>
            {a.techniques.length > 0 && (
              <>
                <h3>Resembles (ATT&CK)</h3>
                {a.techniques.map((t: any) => (
                  <div key={t.external_id} className="small">
                    <p>{t.url ? <a href={t.url} target="_blank" rel="noreferrer noopener">{t.external_id}</a> : t.external_id} {t.name ?? <span className="muted">reference record not loaded</span>} <Label v="public" /> <span className="muted">{t.tactics?.join(", ")} · {t.mapping_basis}{t.attack_version ? ` · ATT&CK v${t.attack_version}` : ""}</span></p>
                    {t.countermeasures.length > 0 && (
                      <details><summary>{t.countermeasures.length} D3FEND countermeasures published for this technique</summary>
                        <ul>{t.countermeasures.map((c: any) => <li key={c.external_id}><code>{c.external_id}</code> {c.label} <span className="muted">({c.tactic})</span>{" "}
                          {c.linked_controls?.length > 0
                            ? <span>— your linked control{c.linked_controls.length > 1 ? "s" : ""}: {c.linked_controls.map((k: any) => <span key={k.id}><a href={`#/compliance/c-${k.id}`}>{k.control_ref}</a> <State v={k.status} /> </span>)}</span>
                            : <span className="muted small">— no control linked</span>}</li>)}</ul>
                      </details>
                    )}
                  </div>
                ))}
                {a.technique_mapping_note && <p className="small">About this mapping: {a.technique_mapping_note}</p>}
                <p className="muted small">{a.technique_note} A linked control shows the status of that control's evidence; "no control linked" means nobody has linked one, not that nothing is in place.</p>
              </>
            )}
            {a.techniques.length === 0 && a.technique_note && <p className="muted small" data-testid="technique-unmapped">Not mapped to a technique: {a.technique_note}</p>}
            <h3>Evidence ({a.events.length} event(s))</h3>
            {a.events.length ? <ul className="small">{a.events.map((e: any) => <li key={e.id}>{when(e.observed_at)} · {e.event_class} {e.outcome} · <code>{e.evidence_ref}</code> <Label v={e.classification} /></li>)}</ul>
              : <p className="muted small">No raw events; derived from finding {JSON.stringify(a.evidence)}.</p>}
            {a.labels.length > 0 && (
              <>
                <h3>Judgements</h3>
                <ul className="small">{a.labels.map((l: any, i: number) => <li key={l.id}><State v={l.disposition} /> {when(l.created_at)} · {l.labelled_by ?? "unknown user"}{l.note ? ` · ${l.note}` : ""}{i > 0 ? " (superseded)" : ""}</li>)}</ul>
              </>
            )}
            {isAnalyst(me) && a.status !== "closed" && (
              <div className="actions wrap">
                {a.status === "open" && <button disabled={act.busy} onClick={() => triage(a, { status: "acknowledged" })}>Acknowledge</button>}
                <button disabled={act.busy} onClick={() => triage(a, { status: "acknowledged", disposition: "true_positive" })}>Confirm true positive</button>
                <button disabled={act.busy} onClick={() => triage(a, { status: "closed", disposition: "false_positive" })}>Close as false positive</button>
                <button disabled={act.busy} onClick={() => triage(a, { status: "closed", disposition: "benign" })}>Close as benign</button>
              </div>
            )}
          </>
        )}</Async></aside>}
      </div>
      <h2>Rule quality from analyst judgements</h2>
      <Async q={quality}>{(d) => (
        <>
          <Table caption="Rule quality" rows={d.items.map((r: any) => ({ ...r, id: `${r.rule_id}@${r.rule_version}` }))} cols={[
            { h: "Rule", r: (r: any) => <>{r.title ?? r.rule_id}<br /><span className="muted">{r.rule_id}@{r.rule_version}{r.is_current_version ? "" : " (earlier version)"}</span></> },
            { h: "Alerts", r: (r: any) => r.alerts }, { h: "Judged", r: (r: any) => r.labelled },
            { h: "True positive", r: (r: any) => r.true_positive }, { h: "False positive", r: (r: any) => r.false_positive }, { h: "Benign", r: (r: any) => r.benign },
            { h: "True-positive share of judged", r: (r: any) => share(r) },
            { h: "Enough to act on", r: (r: any) => (r.sufficient ? "yes" : `no (fewer than ${d.min_labels} judged)`) }]} />
          {d.items.filter((r: any) => r.threshold?.sweep.length).map((r: any) => (
            <details key={r.rule_id} className="card"><summary>What a higher threshold would have kept: {r.rule_id} (now {r.threshold.current} {r.threshold.parameter})</summary>
              <Table caption={`Threshold comparison for ${r.rule_id}`} rows={r.threshold.sweep.map((x: any) => ({ ...x, id: String(x.threshold) }))} cols={[
                { h: "Threshold", r: (x: any) => `${x.threshold}${x.is_current ? " (current)" : ""}` }, { h: "Judged alerts kept", r: (x: any) => x.alerts_kept },
                { h: "True positives kept", r: (x: any) => x.true_positives_kept }, { h: "True positives lost", r: (x: any) => x.true_positives_dropped },
                { h: "Other alerts kept", r: (x: any) => x.not_true_positive_kept }, { h: "True-positive share", r: (x: any) => share(x) }]} />
              <p className="muted small">{r.threshold.note}{r.threshold.sweep_complete === false && ` The highest measured value is ${r.threshold.highest_measured}; thresholds above the last row were not compared.`}</p>
            </details>
          ))}
          <ul className="muted small">{d.caveats.map((c: string) => <li key={c}>{c}</li>)}</ul>
        </>
      )}</Async>
      {isAnalyst(me) && <RuleReplay onRecorded={() => setProposalsKey((k) => k + 1)} />}
      <DestinationRuleSettings can={me.user.role === "tenant_admin"} />
      <CandidateReplay can={isAnalyst(me)} />
      <RuleProposals me={me} key={proposalsKey} />
      {cross.data && <div className="card" data-testid="alerts-cross-source">
        <h3>Alerts on one asset from different origins</h3>
        {cross.data.complete !== true ? <p role="status">No grouping: {cross.data.reason}</p>
          : cross.data.groups.length === 0 ? <p className="state">No asset has open alerts that rest on records from more than one origin.</p>
          : <Table caption="Assets with alerts from different origins" rows={cross.data.groups.map((g: any) => ({ ...g, id: g.asset.id }))} cols={[
            { h: "Asset", r: (g: any) => <>{g.asset.name}<br /><code className="small">{g.asset.external_id}</code></> },
            { h: "Origins", r: (g: any) => g.origins.join(", ") },
            { h: "Alerts", r: (g: any) => <ul className="plain">{g.alerts.map((a: any) => <li key={a.id}>{a.title} <span className="muted">({a.severity}, {a.origins.join(", ")})</span></li>)}</ul> },
            { h: "In time", r: (g: any) => g.time.different_origins_within_hours === null ? <span className="muted">no two time windows to compare</span>
              : g.time.different_origins_within_hours ? `within ${cross.data.hours} hours of each other` : `more than ${cross.data.hours} hours apart` },
            { h: "Incident", r: (g: any) => g.incidents.length ? g.incidents.map((i: string) => <a key={i} href={`#/incidents/${i}`}>{short(i)} </a>) : <span className="muted">none opened</span> }]} />}
        <p className="muted small">{cross.data.caution}</p>
      </div>}
    </Page>
  );
}

function RuleProposals({ me }: { me: Me }) {
  const act = useAction();
  const list = useFetch("/rule-proposals");
  const [comment, setComment] = useState("");
  const decide = (id: string, path: string, body?: unknown) => act.run(async () => {
    const out = await api(`/rule-proposals/${id}/${path}`, { method: "POST", body });
    list.reload(); setComment("");
    return `Proposal ${out.status}. The rule itself is unchanged; it changes only through a code change.`;
  });
  return (
    <>
      <h2>Rule-change proposals</h2>
      <Async q={list}>{(d) => (
        <>
          <p className="muted small">{d.note}</p>
          {isApprover(me) && d.items.some((x: any) => x.status === "pending") && <label>Review comment (optional)<input value={comment} onChange={(e) => setComment(e.target.value)} maxLength={2000} /></label>}
          {act.status}
          {d.items.length === 0 ? <p className="state">No proposals. An analyst can replay a candidate above and put it on record.</p> : <Table caption="Rule-change proposals" rows={d.items} cols={[
            { h: "Proposed", r: (x: any) => when(x.created_at) },
            { h: "Rule", r: (x: any) => `${x.rule_id} (version ${x.rule_version})` },
            { h: "Candidate", r: (x: any) => `${x.proposed_params.threshold} failures in ${x.proposed_params.window_seconds / 60} min (shipped: ${x.current_params.threshold} in ${x.current_params.window_seconds / 60} min)` },
            { h: "Replay at the time", r: (x: any) => `${x.replay.events_replayed} events: keeps ${x.replay.difference.current_alerts_kept}, drops ${x.replay.difference.current_alerts_dropped}, adds ${x.replay.difference.new_alerts}; enough judgements: ${x.replay.judgements.sufficient ? "yes" : "no"}` },
            { h: "Reasons", r: (x: any) => x.rationale },
            { h: "Status", r: (x: any) => `${x.status}${x.review_comment ? `: ${x.review_comment}` : ""}${x.stale ? " (the rule has changed since the replay)" : ""}${x.in_effect ? " (the shipped rule has these settings)" : x.status === "approved" ? " (not in effect: needs a code change)" : ""}` },
            { h: "Actions", r: (x: any) => (x.status !== "pending" ? "—" : (
              <>
                {isApprover(me) && x.submitted_by !== me.user.id && <><button disabled={act.busy || x.stale} onClick={() => decide(x.id, "review", { decision: "approve", comment: comment || null })}>Approve</button>{" "}
                  <button disabled={act.busy} onClick={() => decide(x.id, "review", { decision: "reject", comment: comment || null })}>Reject</button></>}
                {x.submitted_by === me.user.id && <button disabled={act.busy} onClick={() => decide(x.id, "withdraw")}>Withdraw</button>}
                {!isApprover(me) && x.submitted_by !== me.user.id && "awaiting review"}
                {isApprover(me) && x.submitted_by === me.user.id && " (someone else must decide)"}
              </>)) }]} />}
        </>
      )}</Async>
    </>
  );
}

const GROUPS: [string, string][] = [["candidate", "Would count towards an alert"], ["destination_listed", "Destination on the supplied list"],
  ["destination_internal", "Destination inside the internal ranges"], ["source_not_internal", "Source outside the internal ranges"],
  ["destination_not_routable", "Destination is multicast, loopback, link-local or reserved, and not on the list"],
  ["no_usable_addresses", "Could not be decided: no usable pair of addresses"]];

/** The tenant's stored settings of the shipped rule unlisted-destination: the ranges it calls internal and the destinations it allows. */
function DestinationRuleSettings({ can }: { can: boolean }) {
  const q = useFetch("/detection-rules/unlisted-destination/settings");
  const act = useAction();
  const list = (v: FormDataEntryValue | null) => String(v ?? "").split(/[\s,]+/).filter(Boolean);
  return (
    <section data-testid="destination-settings">
      <h2>Destination rule: this tenant's settings</h2>
      <Async q={q}>{(d) => {
        const submit = (ev: FormEvent<HTMLFormElement>) => {
          ev.preventDefault();
          const fd = new FormData(ev.currentTarget);
          const body = { internal_ranges: list(fd.get("internal")), allowed_destinations: list(fd.get("allowed")), expected_version: d.version };
          act.run(async () => {
            // On a refusal the stored settings are read again, so a conflict shows what is stored and the next attempt uses its version.
            try { await api("/detection-rules/unlisted-destination/settings", { method: "PUT", body }); } finally { q.reload(); }
            return "Settings stored. They apply to sensor records judged from now on.";
          });
        };
        return (<>
          <p><strong>Rule unlisted-destination:</strong> <span className="tag">{d.configured ? "Configured: raises alerts" : "Not configured: raises nothing"}</span></p>
          {d.state_note && <p className="small">{d.state_note}</p>}
          {d.unused_entries?.length > 0 && <ul className="small" aria-label="Stored entries the rule does not use">
            {d.unused_entries.map((u: any) => <li key={u.entry}><code>{u.entry}</code>: not used, {u.reason}</li>)}</ul>}
          <KV items={[["Internal ranges", d.internal_ranges.join(", ") || "None set"], ["Allowed destinations", d.allowed_destinations.join(", ") || "None set"],
            ["Last changed", d.updated_at ? when(d.updated_at) : "Never"]]} />
          {can ? <form className="card inline" onSubmit={submit} key={d.version}>
            <label>Internal ranges to store (CIDR, separated by spaces; empty switches the rule off)<input name="internal" defaultValue={d.internal_ranges.join(" ")} placeholder="10.0.0.0/8" /></label>
            <label>Allowed destinations to store (optional)<input name="allowed" defaultValue={d.allowed_destinations.join(" ")} placeholder="198.51.100.0/24" /></label>
            <button disabled={act.busy}>Store settings</button>
          </form> : <p className="muted small">Changing the settings needs the tenant administrator role.</p>}
          {act.status}
          <p className="muted small">{d.note} A sensor record is not a connection log: an alert from this rule does not show that a connection succeeded or that data was transferred.</p>
        </>);
      }}</Async>
    </section>
  );
}

/** The destination rule's replay: its logic on stored sensor records with ranges from this form. The replay writes nothing. */
function CandidateReplay({ can }: { can: boolean }) {
  const q = useFetch("/detection-candidates");
  const act = useAction();
  const [res, setRes] = useState<any>(null);
  const list = (v: FormDataEntryValue | null) => String(v ?? "").split(/[\s,]+/).filter(Boolean);
  const submit = (ev: FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    const fd = new FormData(ev.currentTarget);
    const body: Record<string, unknown> = { internal: list(fd.get("internal")), allowed: list(fd.get("allowed")) };
    for (const k of ["since", "until"]) if (fd.get(k)) body[k] = new Date(String(fd.get(k))).toISOString();
    act.run(async () => { setRes(null); setRes(await api("/detection-candidates/unlisted-destination/replay", { method: "POST", body })); });
  };
  return (
    <section data-testid="candidate-replay">
      <h2>Destination rule: replay with other ranges</h2>
      <Async q={q}>{(d) => (<>{d.items.map((c: any) => (
        <div key={c.id}>
          <p><strong>{c.title}</strong> <span className="tag">{c.status === "shipped_as_rule" ? "replay, writes nothing; also a shipped rule" : "candidate, raises no alert"}</span></p>
          <p className="muted small">{c.logic} {d.note}</p>
        </div>))}</>)}</Async>
      {can ? <form className="card inline" onSubmit={submit}>
        <label>Internal ranges (CIDR, separated by spaces)<input name="internal" required placeholder="10.0.0.0/8" /></label>
        <label>Listed destinations (optional)<input name="allowed" placeholder="198.51.100.0/24" /></label>
        <label>Records from (optional)<input name="since" type="datetime-local" /></label>
        <label>Records before (optional)<input name="until" type="datetime-local" /></label>
        <button disabled={act.busy}>Replay with these ranges</button>
      </form> : <p className="muted small">The replay needs the analyst role.</p>}
      {act.status}
      {res && (
        <section className="card" aria-label="Destination replay result">
          <p><strong>Read {res.events_replayed} stored sensor record(s): {res.candidate.alerts} alert(s) these ranges would give on {res.candidate.assets} asset(s), {res.candidate.destinations} destination(s).</strong> Nothing was written. {res.shipped_note}</p>
          <KV items={GROUPS.map(([k, t]) => [t, res.records[k]])} />
          {res.samples.length > 0 && <Table caption="Alerts these ranges would give, most records first" rows={res.samples.map((x: any, i: number) => ({ ...x, id: i }))} cols={[
            { h: "Asset", r: (x: any) => <a href={`#/assets/${x.asset_id}`}>{short(x.asset_id)}</a> },
            { h: "Destination address", r: (x: any) => <code>{x.destination}</code> }, { h: "Day (UTC)", r: (x: any) => x.day },
            { h: "Records", r: (x: any) => x.records }, { h: "Ports named", r: (x: any) => x.destination_ports.join(", ") || "None" },
            { h: "Sensor file kind", r: (x: any) => x.sources.join(", ") },
          ]} />}
          <p className="muted small">{res.judgements.note}</p>
          <ul className="small">{res.caveats.map((c: string, i: number) => <li key={i}>{c}</li>)}</ul>
        </section>
      )}
    </section>
  );
}

function RuleReplay({ onRecorded }: { onRecorded: () => void }) {
  const act = useAction();
  const [res, setRes] = useState<any>(null);
  const [sent, setSent] = useState<Record<string, unknown> | null>(null);
  const [why, setWhy] = useState("");
  const record = () => act.run(async () => {
    await api("/detection-rules/auth-failure-burst/proposals", { method: "POST", body: { ...sent, rationale: why } });
    setWhy(""); onRecorded();
    return "Proposal recorded for review by a second person. The rule is unchanged.";
  });
  const submit = (ev: FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    const fd = new FormData(ev.currentTarget);
    const body: Record<string, unknown> = { threshold: Number(fd.get("threshold")), window_seconds: Number(fd.get("minutes")) * 60 };
    for (const k of ["since", "until"]) if (fd.get(k)) body[k] = new Date(String(fd.get(k))).toISOString();
    act.run(async () => { setRes(null); setSent(body); setRes(await api("/detection-rules/auth-failure-burst/replay", { method: "POST", body })); });
  };
  const judged = (t: any) => `${t.true_positive} true positive, ${t.false_positive} false positive, ${t.benign} benign, ${t.unjudged} not judged`;
  const side = (x: any, label: string) => ({ id: label, label, ...x });
  return (
    <>
      <h2>Replay stored events against a candidate threshold</h2>
      <p className="muted small">Shows what the authentication-failure rule would have raised with other settings, next to the rule as shipped. Nothing is changed: no alert is written and the rule keeps its threshold. A rule only changes through a reviewed code change.</p>
      <form className="card inline" onSubmit={submit}>
        <label>Candidate threshold (failures)<input name="threshold" type="number" min={2} max={10000} defaultValue={5} required /></label>
        <label>Candidate window (minutes)<input name="minutes" type="number" min={1} max={1440} defaultValue={10} required /></label>
        <label>Events from (optional)<input name="since" type="datetime-local" /></label>
        <label>Events before (optional)<input name="until" type="datetime-local" /></label>
        <button disabled={act.busy}>Replay</button>
      </form>
      {act.status}
      {res && (
        <div className="card" aria-label="Replay result">
          <p><strong>Replayed {res.events_replayed} stored authentication failures on {res.assets_with_events} asset(s).</strong> {res.interval.first_event ? `Event time ${when(res.interval.first_event)} to ${when(res.interval.last_event)}.` : "No stored events match."}</p>
          <Table caption="Replay comparison" rows={[side(res.current, `Rule as shipped (version ${res.current.rule_version})`), side(res.candidate, "Candidate (not applied)")]} cols={[
            { h: "Configuration", r: (x: any) => x.label }, { h: "Threshold", r: (x: any) => x.threshold }, { h: "Window", r: (x: any) => `${x.window_seconds / 60} min` },
            { h: "Alerts it would raise", r: (x: any) => x.alerts }, { h: "Medium", r: (x: any) => x.by_severity.medium }, { h: "High", r: (x: any) => x.by_severity.high }]} />
          <KV items={[
            ["Current alerts the candidate keeps", `${res.difference.current_alerts_kept} (${judged(res.judgements.kept)})`],
            ["Current alerts the candidate drops", `${res.difference.current_alerts_dropped} (${judged(res.judgements.dropped)})`],
            ["Alerts only the candidate raises", `${res.difference.new_alerts} (never raised, so never judged)`],
            ["Enough judgements to act on", res.judgements.sufficient ? "yes" : "no"],
          ]} />
          <ul className="muted small">{res.caveats.map((c: string) => <li key={c}>{c}</li>)}</ul>
          <form className="inline" onSubmit={(e) => { e.preventDefault(); record(); }}>
            <label>Reasons for proposing this candidate<input value={why} onChange={(e) => setWhy(e.target.value)} minLength={20} maxLength={2000} required placeholder="At least 20 characters" /></label>
            <button disabled={act.busy}>Record as a proposal</button>
            <span className="muted small">The server replays the candidate again and stores that result. A second person decides; the rule still changes only through a code change.</span>
          </form>
        </div>
      )}
    </>
  );
}

export function Incidents({ me, arg }: P) {
  return arg ? <IncidentDetail me={me} id={arg} /> : <IncidentList />;
}

function IncidentList() {
  const q = useFetch("/incidents");
  return (
    <Page title="Incidents" sub="Cases opened from alerts. Open a case from the Alert triage page.">
      <Async q={q} empty="No incidents. Select alerts on the Alert triage page to open one.">{(d) => (
        <Table caption="Incidents" rows={d.items} onRow={(i: any) => (window.location.hash = `#/incidents/${i.id}`)} cols={[
          { h: "Title", r: (i: any) => i.title }, { h: "Severity", r: (i: any) => <Sev v={i.severity} /> }, { h: "Status", r: (i: any) => <State v={i.status} /> },
          { h: "Alerts", r: (i: any) => i.alert_count }, { h: "Opened", r: (i: any) => when(i.created_at) }]} />
      )}</Async>
    </Page>
  );
}

const NEXT: Record<string, string[]> = { open: ["investigating", "closed"], investigating: ["contained_simulated", "closed"], contained_simulated: ["investigating", "closed"], closed: [] };

function IncidentDetail({ me, id }: { me: Me; id: string }) {
  const q = useFetch(`/incidents/${id}`);
  const resp = useFetch(`/incidents/${id}/ai-response`);
  const reach = useFetch(`/incidents/${id}/impact`);
  const [code, setCode] = useState("");
  const [run, setRun] = useState<any>(null);
  const act = useAction();
  const analyst = isAnalyst(me);
  const analyse = () => act.run(async () => { setRun(await api("/agent-runs", { method: "POST", body: { task_type: "incident_summary", incident_id: id } })); q.reload(); });
  const addEvidence = (ev: FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    const form = ev.currentTarget; const fd = new FormData(form);
    act.run(async () => { await api("/evidence", { method: "POST", body: { content_text: fd.get("note"), description: fd.get("description"), classification: "internal", incident_id: id } }); form.reset(); q.reload(); return "Evidence registered and hashed."; });
  };
  const exportIt = () => act.run(async () => {
    const e = await api("/exports", { method: "POST", body: { incident_id: id } });
    await download(`/exports/${e.id}/download`, `acip-export-${e.id}.zip`);
    return `Export ${short(e.id)} created: ${Object.keys(e.manifest.files).length} files, manifest signed (${e.signature_algorithm}). Verify with scripts/verify_export.py.`;
  });
  return (
    <Page title="Incident workspace" sub={<a href="#/incidents">All incidents</a>}>
      {act.status}
      <Async q={q}>{(i) => (
        <>
          <div className="card">
            <h2>{i.title}</h2>
            <p><Sev v={i.severity} /> <State v={i.status} /> opened {when(i.created_at)}</p>
            <div className="actions wrap">
              {analyst && NEXT[i.status].map((s) => <button key={s} disabled={act.busy} onClick={() => act.run(async () => { await api(`/incidents/${id}`, { method: "PATCH", body: s === "closed" && code ? { status: s, disposition_code: code } : { status: s } }); q.reload(); resp.reload(); })}>Mark {s.replace("_", " ")}</button>)}
              {analyst && <button disabled={act.busy} onClick={analyse}>Run evidence-backed summary</button>}
              {analyst && <a className="button" href={`#/plans/new-${id}`}>Draft response plan</a>}
              {["analyst", "auditor", "tenant_admin"].includes(me.user.role) && <button disabled={act.busy} onClick={exportIt}>Export evidence bundle</button>}
            </div>
          </div>
          {resp.data?.has_containment && <div className="card" data-testid="ai-response">
            <h3>AI response: {String(resp.data.stage).replace(/_/g, " ")}</h3>
            <ol className="stages" aria-label="Stages of the response">{resp.data.stages.map((s: string) => <li key={s} aria-current={s === resp.data.stage ? "step" : undefined}>{s === resp.data.stage ? <strong>{s.replace(/_/g, " ")} (now)</strong> : s.replace(/_/g, " ")}</li>)}</ol>
            <Table caption="What was recorded" rows={resp.data.steps.map((s: any, n: number) => ({ ...s, id: `${n}` }))} cols={[
              { h: "When", r: (s: any) => when(s.at) }, { h: "Step", r: (s: any) => s.step }, { h: "Agent", r: (s: any) => s.agent },
              { h: "By", r: (s: any) => s.by ? short(s.by) : "—" }]} />
            {resp.data.closing_problems.length > 0 ? <p data-testid="closing-problems"><strong>Cannot be closed yet.</strong> {resp.data.closing_problems.join(" ")} See <a href="#/ai">AI activity</a>, Response review, Containment.</p>
              : i.status !== "closed" && analyst && <p><label>Disposition, needed to close this incident{" "}
                <select data-testid="disposition-code" value={code} onChange={(e) => setCode(e.target.value)}><option value="">choose</option>
                  {Object.entries(resp.data.dispositions).map(([k, v]) => <option key={k} value={k}>{String(v)}</option>)}</select></label></p>}
            {i.disposition_code && <p>Closed as: {resp.data.dispositions[i.disposition_code]}</p>}
            <p className="muted small">{resp.data.note}</p>
          </div>}
          {reach.data && <div className="card" data-testid="incident-reach">
            <h3>Services that could be affected</h3>
            {reach.data.complete !== true ? <p role="status">Not worked out: {reach.data.reason}</p>
              : reach.data.uncertainty.alerts === 0 ? <p className="state">No alert is attached to this incident, so there is no asset to start from. That is not a finding that nothing is affected.</p>
              : reach.data.services.length === 0 ? <p className="state">No declared service rests on the assets this incident's alerts name. Dependencies nobody declared are not known here.</p>
              : <Table caption="Services that declare they rest on an asset named by this incident's alerts" rows={reach.data.services.map((s: any) => ({ ...s, id: s.service.id }))} cols={[
                { h: "Service", r: (s: any) => <>{s.service.name}{s.service.criticality != null && <span className="muted"> · criticality {s.service.criticality}</span>}</> },
                { h: "Rests on", r: (s: any) => <>{s.rests_on.join(", ")}<br /><span className="muted">{s.fewest_steps === 1 ? "directly" : `${s.fewest_steps} declared steps away`}</span></> },
                { h: "Declared fallback", r: (s: any) => s.without_declared_fallback ? "None on at least one path" : "On every path" },
                { h: "Stated objectives", r: (s: any) => s.stated_objectives.rto_minutes == null && s.stated_objectives.rpo_minutes == null ? <span className="muted">none stated</span>
                  : `RTO ${s.stated_objectives.rto_minutes ?? "—"} min, RPO ${s.stated_objectives.rpo_minutes ?? "—"} min` }]} />}
            {reach.data.complete === true && reach.data.uncertainty.alerts > 0 && <ul className="small" aria-label="What this does not show">
              {reach.data.uncertainty.alerts_naming_no_asset > 0 && <li>{reach.data.uncertainty.alerts_naming_no_asset} alerts name no asset and add nothing here.</li>}
              {reach.data.uncertainty.named_assets_no_service_declares.length > 0 && <li>No service declares: {reach.data.uncertainty.named_assets_no_service_declares.join(", ")}.</li>}
              <li>Not known: {reach.data.uncertainty.not_known.join("; ")}.</li></ul>}
            <p className="muted small">{reach.data.caution}</p>
          </div>}
          {run && <AgentResult run={run} />}
          <div className="split even">
            <div>
              <h2>Timeline</h2>
              <ol className="timeline">{i.timeline.map((t: any, n: number) => (
                <li key={n}><time>{when(t.at)}</time> <Label v={t.source_type} /> {t.description} {t.evidence_ref && <code>{t.evidence_ref}</code>}</li>))}</ol>
            </div>
            <div>
              <h2>Alerts</h2>
              <Table caption="Incident alerts" rows={i.alerts} cols={[{ h: "Alert", r: (a: any) => a.title }, { h: "Asset", r: (a: any) => <a href={`#/graph/${encodeURIComponent(`Asset:${a.asset_id}`)}`}>{a.asset_name}</a> }, { h: "Severity", r: (a: any) => <Sev v={a.severity} /> }]} />
              <h2>Plans</h2>
              {i.plans.length ? <Table caption="Plans" rows={i.plans} onRow={(p: any) => (window.location.hash = `#/plans/${p.id}`)} cols={[{ h: "Action", r: (p: any) => p.action_type }, { h: "State", r: (p: any) => <State v={p.state} /> }, { h: "Created", r: (p: any) => when(p.created_at) }]} /> : <p className="muted">No plans drafted.</p>}
              <h2>Evidence</h2>
              {i.evidence.length ? <Table caption="Evidence" rows={i.evidence} cols={[{ h: "Description", r: (e: any) => e.description ?? e.uri }, { h: "SHA-256", r: (e: any) => <code title={e.sha256}>{short(e.sha256, 16)}</code> }, { h: "Collected", r: (e: any) => when(e.collected_at) }]} /> : <p className="muted">No evidence registered.</p>}
              {analyst && <form className="card" onSubmit={addEvidence}><strong>Add analyst note as evidence</strong>
                <label>Description<input name="description" required maxLength={200} /></label>
                <label>Note<textarea name="note" required rows={3} /></label><button disabled={act.busy}>Register evidence</button></form>}
            </div>
          </div>
        </>
      )}</Async>
    </Page>
  );
}

function AgentResult({ run }: { run: any }) {
  const out = run.result?.output;
  return (
    <div className="card" aria-label="Agent analysis">
      <h2>Analysis <State v={run.status} /></h2>
      <p className="muted small">Provider: {run.provider} ({run.model ?? "none"}) · {run.tokens_used} tokens (estimate) · template-generated, not reviewed. It cannot take actions.</p>
      {!out ? <div className="banner warn">No usable analysis: {run.error}. Review the evidence manually.</div> : (
        <>
          <p>{out.summary}</p>
          <h3>Claims (each cites evidence)</h3><ul>{out.claims.map((c: any, n: number) => <li key={n}>{c.text} <span className="muted small">[{c.evidence_ids.length} evidence item(s)]</span></li>)}</ul>
          <h3>Hypotheses (unverified)</h3><ul>{out.hypotheses.map((h: any, n: number) => <li key={n}>{h.text}</li>)}</ul>
          <h3>Uncertainties</h3><ul>{out.uncertainties.map((u: string) => <li key={u}>{u}</li>)}</ul>
          {out.recommendation_ids.length > 0 && <p>Suggested internal review actions: {out.recommendation_ids.map((r: string) => <code key={r}>{r} </code>)} (draft a plan to proceed; nothing happens automatically).</p>}
        </>
      )}
    </div>
  );
}

export function Plans({ me, arg }: P) {
  if (arg?.startsWith("new")) return <PlanNew me={me} incidentId={arg.length > 4 ? arg.slice(4) : undefined} />;
  return arg ? <PlanDetail me={me} id={arg} /> : <PlanList me={me} />;
}

function PlanList({ me }: { me: Me }) {
  const q = useFetch("/plans");
  return (
    <Page title="Plans and approval" sub="Simulated response plans. Nothing on this page changes an external system." actions={isAnalyst(me) && <a className="button" href="#/plans/new">Draft plan</a>}>
      <Async q={q} empty="No plans yet.">{(d) => (
        <Table caption="Plans" rows={d.items} onRow={(p: any) => (window.location.hash = `#/plans/${p.id}`)} cols={[
          { h: "Action", r: (p: any) => p.action_type }, { h: "State", r: (p: any) => <State v={p.state} /> }, { h: "Targets", r: (p: any) => p.target_asset_ids.length },
          { h: "Policy", r: (p: any) => p.policy_decision?.rule ?? "—" }, { h: "Expires", r: (p: any) => when(p.expires_at) }, { h: "Created", r: (p: any) => when(p.created_at) }]} />
      )}</Async>
    </Page>
  );
}

function PlanNew({ me, incidentId }: { me: Me; incidentId?: string }) {
  const types = useFetch("/action-types");
  const assets = useFetch("/assets?limit=200");
  const sims = useFetch("/simulations?limit=20");
  const act = useAction();
  const [key] = useState(() => `ui-${crypto.randomUUID()}`);
  const submit = (ev: FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    const fd = new FormData(ev.currentTarget);
    act.run(async () => {
      const p = await api("/plans", { method: "POST", body: { incident_id: incidentId, action_type: fd.get("action_type"), target_asset_ids: fd.getAll("targets"),
        rationale: fd.get("rationale"), expected_outcome: fd.get("expected_outcome"), rollback_description: fd.get("rollback"), idempotency_key: key, simulation_run_ids: fd.getAll("sims") } });
      window.location.hash = `#/plans/${p.id}`;
    });
  };
  if (!isAnalyst(me)) return <Page title="Draft plan"><div className="banner">Your role cannot draft plans.</div></Page>;
  return (
    <Page title="Draft plan" sub={incidentId ? `Linked to incident ${short(incidentId)}` : "Not linked to an incident"}>
      {act.status}
      <Async q={types}>{(t) => <Async q={assets}>{(a) => (
        <form className="card form" onSubmit={submit}>
          <label>Action type (versioned registry {t.registry_version})
            <select name="action_type" required>{t.items.map((x: any) => <option key={x.id} value={x.id}>{x.title} · {x.policy_class} · {x.mvp_handling}</option>)}</select></label>
          <p className="muted small">External-change actions (R3/R4) are listed so you can see the policy deny them. There is no free-form command field.</p>
          <label>Target assets<select name="targets" multiple required size={Math.min(6, Math.max(2, a.items.length))}>{a.items.map((x: any) => <option key={x.id} value={x.id}>{x.name} ({x.external_id}){x.safety_class !== "standard" ? ` · ${x.safety_class}` : ""}</option>)}</select></label>
          <label>Rationale<textarea name="rationale" required minLength={10} rows={3} /></label>
          <label>Expected outcome<input name="expected_outcome" required minLength={5} /></label>
          <label>Rollback description<input name="rollback" required minLength={5} defaultValue="No external change is made; nothing to roll back." /></label>
          {(sims.data?.items ?? []).length > 0 && (
            <label>What-if runs you cite as context (optional)<select name="sims" multiple size={Math.min(4, sims.data.items.length)}>
              {sims.data.items.map((r: any) => <option key={r.id} value={r.id}>{r.name} · {r.model_version}</option>)}</select></label>
          )}
          <p className="muted small">A cited what-if is your context for the reviewer. It does not create, change or approve the plan, and the policy check does not read it.</p>
          <button className="primary" disabled={act.busy}>Validate plan against policy</button>
        </form>
      )}</Async>}</Async>
    </Page>
  );
}

function PlanDetail({ me, id }: { me: Me; id: string }) {
  const q = useFetch(`/plans/${id}`);
  const act = useAction();
  const review = (p: any, decision: string) => act.run(async () => {
    const r = await api(`/plans/${id}/review`, { method: "POST", body: { decision, digest: p.approval_digest } });
    q.reload();
    return `Review outcome: ${r.outcome.replace(/_/g, " ")}.`;
  });
  return (
    <Page title="Plan" sub={<a href="#/plans">All plans</a>}>
      {act.status}
      <Async q={q}>{(p) => {
        const sim = p.simulation_summary;
        const own = p.requested_by === me.user.id;
        return (
          <>
            <div className="card">
              <h2>{p.action_type} <State v={p.state} /></h2>
              <div className="banner">Simulation only. {p.state === "VERIFIED_SIMULATION" ? "The simulation was approved and re-verified. Nothing was executed against any external system." : "No state on this page means an action was carried out."}</div>
              <KV items={[["Rationale", p.rationale], ["Expected outcome", p.expected_outcome], ["Rollback", p.rollback_description], ["Targets", p.target_asset_ids.length],
                ["Policy decision", p.policy_decision?.rule ? `${p.policy_decision.allow ? "allow" : "DENY"} · ${p.policy_decision.rule}: ${p.policy_decision.reason}` : "—"],
                ["Policy version", p.policy_version], ["Scope hash", <code>{short(p.scope_hash, 16)}</code>], ["Expires", when(p.expires_at)],
                ["Incident", p.incident_id ? <a href={`#/incidents/${p.incident_id}`}>{short(p.incident_id)}</a> : "—"],
                ["What-if runs cited by the author", (p.cited_simulations ?? []).length ? p.cited_simulations.map((c: any) => (c.stored ? `${c.name} (${c.model_version})` : `${short(c.id)} (no longer stored)`)).join("; ") : "none"]]} />
              {p.state === "VALIDATED" && isAnalyst(me) && <button className="primary" disabled={act.busy} onClick={() => act.run(async () => { await api(`/plans/${id}/simulate`, { method: "POST" }); q.reload(); })}>Run simulation</button>}
            </div>
            {sim && (
              <div className="card">
                <h2>Simulation result <span className="tag l-inferred">mode: {sim.mode} · executed: {String(sim.executed)}</span></h2>
                <h3>Preconditions</h3><ul>{sim.preconditions.map((c: any) => <li key={c.name}>{c.passed ? "✓" : "✗"} {c.name}: {c.detail}</li>)}</ul>
                <h3>Service impact if carried out</h3><p className="small">{sim.impact.interpretation}</p>
                {sim.impact.affected?.length ? <Table caption="Affected services" rows={sim.impact.affected} cols={[{ h: "Service", r: (s: any) => s.name }, { h: "Impact", r: (s: any) => <State v={s.impact} /> }, { h: "Path", r: (s: any) => s.path_names.join(" → ") }, { h: "Confidence", r: (s: any) => num(s.confidence, 2) }]} /> : <p className="muted">No services affected.</p>}
              </div>
            )}
            {p.state === "REVIEW_REQUIRED" && (
              <div className="card">
                <h2>Independent review</h2>
                <p className="small">Approval is bound to digest <code>{short(p.approval_digest, 16)}</code> (plan, scope, policy version, expiry, simulation). Any change invalidates it.</p>
                {!isApprover(me) ? <p className="muted">Waiting for a user with the approver role.</p> : own ? <p className="muted">You drafted this plan; a different person must review it.</p> : (
                  <div className="actions"><button className="primary" disabled={act.busy} onClick={() => review(p, "approve")}>Approve simulation review</button><button disabled={act.busy} onClick={() => review(p, "reject")}>Reject</button></div>)}
              </div>
            )}
            {p.reviews.length > 0 && <><h2>Review history</h2><Table caption="Reviews" rows={p.reviews} cols={[{ h: "When", r: (r: any) => when(r.created_at) }, { h: "Decision", r: (r: any) => r.decision }, { h: "Outcome", r: (r: any) => <State v={r.outcome} /> }, { h: "Reviewer", r: (r: any) => short(r.reviewer_id) }]} /></>}
          </>
        );
      }}</Async>
    </Page>
  );
}

export function Evidence({ me }: P) {
  const q = useFetch("/evidence");
  const [sel, setSel] = useState<string | null>(null);
  const chain = useFetch(sel ? `/evidence/${sel}/custody` : null);
  const act = useAction();
  const [holder, setHolder] = useState("");
  const said: Record<string, string> = { accessed: "record read", transferred: "handed over (stated)", copy_matches: "copy matches the registered digest",
    copy_differs: "copy differs from the registered digest", copy_missing: "copy is missing", copy_not_held: "no copy held here; not checked" };
  const check = () => act.run(async () => { await api(`/evidence/${sel}/custody/checks`, { method: "POST", body: {} }); chain.reload(); });
  const transfer = (e: FormEvent) => { e.preventDefault(); act.run(async () => { await api(`/evidence/${sel}/custody/transfers`, { method: "POST", body: { holder } }); setHolder(""); chain.reload(); }); };
  return (
    <Page title="Evidence" sub="Registered evidence with content hashes. Missing or expired evidence is never treated as a pass.">
      <Async q={q} empty="No evidence registered. Add evidence from an incident workspace.">{(d) => (
        <Table caption="Evidence" rows={d.items} selected={sel} onRow={(e: any) => setSel(e.id)} cols={[
          { h: "Description", r: (e: any) => e.description ?? "—" }, { h: "URI", r: (e: any) => <code>{e.uri}</code> }, { h: "SHA-256", r: (e: any) => <code title={e.sha256}>{short(e.sha256, 16)}</code> },
          { h: "Classification", r: (e: any) => e.classification }, { h: "Collected", r: (e: any) => when(e.collected_at) },
          { h: "Validity", r: (e: any) => e.expired ? <State v="expired" /> : e.valid_until ? `until ${when(e.valid_until)}` : "no expiry set" },
          { h: "Incident", r: (e: any) => e.incident_id ? <a href={`#/incidents/${e.incident_id}`}>{short(e.incident_id)}</a> : "—" }]} />
      )}</Async>
      {!sel && q.data?.items?.length > 0 && <p className="muted small">Select a record to see its custody chain.</p>}
      {sel && <div className="card" data-testid="custody-chain"><Async q={chain}>{(c) => (
        <>
          <h2>Custody chain</h2>
          <KV items={[["SHA-256 as registered", <code>{short(c.evidence.sha256, 16)}</code>], ["Copy held here", c.evidence.copy_held_here ? "yes" : "no: location and digest only"],
            ["Current holder", c.current_holder ? c.current_holder.holder : "not judged (too many entries)"],
            ["Last check", c.last_check ? (said[c.last_check.state] ?? "never checked") + (c.last_check.at ? `, ${when(c.last_check.at)}` : "") : "not judged (too many entries)"]]} />
          {act.status}
          <Table caption="Custody entries" rows={[{ id: "registered", created_at: c.registered?.at, action: "registered", actor_id: c.registered?.actor_id }, ...c.entries]} cols={[
            { h: "When", r: (e: any) => when(e.created_at) }, { h: "What", r: (e: any) => e.action === "registered" ? "registered" : said[e.action] ?? e.action },
            { h: "Holder stated", r: (e: any) => e.holder ?? "—" }, { h: "By", r: (e: any) => e.actor_id ? <code>{short(e.actor_id)}</code> : "—" }]} />
          {c.complete !== true && <p role="status">More than {c.read_limits.entries} entries; only the first are shown and nothing is judged from them.</p>}
          {isAnalyst(me) && <div className="actions">
            <button disabled={act.busy} onClick={check}>Check held copy against digest</button>
            <form onSubmit={transfer} className="inline"><label>New holder<input value={holder} onChange={(e) => setHolder(e.target.value)} maxLength={200} required /></label> <button disabled={act.busy}>Record hand-over</button></form>
          </div>}
          <p className="muted small">{c.wording}</p>
        </>
      )}</Async></div>}
    </Page>
  );
}
