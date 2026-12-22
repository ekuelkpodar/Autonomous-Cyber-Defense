import cytoscape from "cytoscape";
import { FormEvent, useEffect, useMemo, useRef, useState } from "react";
import type { Me } from "./App";
import { api, qs } from "./api";
import { OutageSimulation } from "./pages5";
import { Async, KV, Label, Page, State, Table, num, short, useAction, useFetch, useSession, when } from "./ui";

type P = { me: Me; arg?: string };
const COLORS: Record<string, string> = { Asset: "#2563eb", BusinessService: "#7c3aed", Identity: "#0891b2", SoftwareComponent: "#64748b", VulnerabilityFinding: "#d97706",
  Vulnerability: "#dc2626", Alert: "#e11d48", Event: "#94a3b8", Incident: "#059669", ActionPlan: "#4f46e5", Control: "#0d9488", Obligation: "#9333ea", Evidence: "#ca8a04", Technique: "#be123c", Countermeasure: "#15803d" };

export function Graph({ arg }: P) {
  const [f, setF] = useSession("graph", { root: "", hops: 2, label: "Asset", hide: [] as string[] });
  const root = arg ? decodeURIComponent(arg) : f.root;
  const nodes = useFetch(`/graph/nodes${qs({ label: f.label, limit: 200 })}`);
  const g = useFetch(root ? `/graph/neighborhood${qs({ node_key: root, hops: f.hops, limit: 300 })}` : null);
  const [sel, setSel] = useState<any>(null);
  const box = useRef<HTMLDivElement>(null);
  const [find, setFind] = useState("");
  const shown = useMemo(() => {
    if (!g.data) return null;
    const ns = g.data.nodes.filter((n: any) => !f.hide.includes(n.label));
    const keys = new Set(ns.map((n: any) => n.node_key));
    return { nodes: ns, edges: g.data.edges.filter((e: any) => keys.has(e.src_key) && keys.has(e.dst_key)) };
  }, [g.data, f.hide]);
  useEffect(() => {
    if (!box.current || !shown) return;
    const cy = cytoscape({
      container: box.current,
      elements: [
        ...shown.nodes.map((n: any) => ({ data: { id: n.node_key, label: n.props.name ?? n.node_key, color: COLORS[n.label] ?? "#888", raw: n } })),
        ...shown.edges.map((e: any) => ({ data: { id: `${e.src_key}|${e.rel}|${e.dst_key}`, source: e.src_key, target: e.dst_key, label: e.rel, inferred: e.asserted ? 0 : 1, raw: e } })),
      ],
      style: [
        { selector: "node", style: { "background-color": "data(color)", label: "data(label)", "font-size": 11, "text-wrap": "ellipsis", "text-max-width": "150px", "text-valign": "bottom", "text-margin-y": 4, color: "#64748b", width: 22, height: 22 } },
        { selector: `node[id = "${root.replace(/"/g, "")}"]`, style: { "border-width": 4, "border-color": "#0f172a", width: 30, height: 30 } },
        { selector: "edge", style: { width: 1.5, "line-color": "#94a3b8", "target-arrow-color": "#94a3b8", "target-arrow-shape": "triangle", "curve-style": "bezier", label: "data(label)", "font-size": 8, color: "#94a3b8", "text-rotation": "autorotate" } },
        { selector: "edge[inferred = 1]", style: { "line-style": "dashed" } },
        { selector: ":selected", style: { "border-width": 4, "border-color": "#f59e0b", "line-color": "#f59e0b", "target-arrow-color": "#f59e0b" } },
        { selector: ".match", style: { "border-width": 4, "border-color": "#f59e0b" } },
      ],
      maxZoom: 1.4, minZoom: 0.2,
      layout: { name: "cose", animate: false, padding: 50, nodeRepulsion: () => 600000, idealEdgeLength: () => 130, nodeOverlap: 40, componentSpacing: 120, randomize: false } as any,
    });
    cy.on("tap", "node, edge", (e) => setSel({ kind: e.target.isNode() ? "node" : "edge", ...e.target.data("raw") }));
    cy.on("dbltap", "node", (e) => { window.location.hash = `#/graph/${encodeURIComponent(e.target.id())}`; });
    if (find) cy.nodes().filter((n) => String(n.data("label")).toLowerCase().includes(find.toLowerCase())).addClass("match");
    return () => cy.destroy();
  }, [shown, root, find]);
  const labels: string[] = g.data ? Array.from(new Set(g.data.nodes.map((n: any) => n.label))) : [];
  return (
    <Page title="Graph explorer" sub="Bounded neighbourhood of one node (max 5 hops; this page asks for at most 300 edges). Dashed edges are inferred; solid edges are asserted by imported data.">
      <div className="filters">
        <label>Node type<select value={f.label} onChange={(e) => setF({ ...f, label: e.target.value })}>{Object.keys(COLORS).map((l) => <option key={l}>{l}</option>)}</select></label>
        <label>Start node<select value={root} onChange={(e) => { setF({ ...f, root: e.target.value }); window.location.hash = `#/graph/${encodeURIComponent(e.target.value)}`; }}>
          <option value="">Choose…</option>{root && !nodes.data?.items.some((n: any) => n.node_key === root) && <option value={root}>{root}</option>}
          {nodes.data?.items.map((n: any) => <option key={n.node_key} value={n.node_key}>{n.props.name}</option>)}</select></label>
        <label>Hops<select value={f.hops} onChange={(e) => setF({ ...f, hops: Number(e.target.value) })}>{[1, 2, 3, 4, 5].map((h) => <option key={h}>{h}</option>)}</select></label>
        <label>Find in graph<input type="search" value={find} onChange={(e) => setFind(e.target.value)} /></label>
      </div>
      {labels.length > 0 && <fieldset className="filters"><legend>Show node types</legend>{labels.map((l) => (
        <label key={l} className="check"><input type="checkbox" checked={!f.hide.includes(l)} onChange={(e) => setF({ ...f, hide: e.target.checked ? f.hide.filter((x) => x !== l) : [...f.hide, l] })} /><span className="dot" style={{ background: COLORS[l] }} />{l}</label>))}</fieldset>}
      {nodes.error && !nodes.data && <div className="banner warn" role="alert">The list of start nodes could not be loaded: {nodes.error.message}. That is not an empty inventory. <button onClick={nodes.reload}>Retry</button></div>}
      {!root ? <p className="state">Choose a start node. If the list is empty, import inventory first; the graph is projected in the background.</p> : (
        <Async q={g}>{(d) => (
          <>
            {d.truncated && <div className="banner warn">Result truncated at {d.limit} edges. Reduce hops or start from a more specific node.</div>}
            <div className="split">
              <div className="graph" ref={box} role="img" aria-label={`Graph with ${shown?.nodes.length} nodes and ${shown?.edges.length} relationships. A table of the same relationships follows.`} />
              <aside className="card" aria-label="Selection detail" aria-live="polite">
                {!sel ? <p className="muted">Select a node or relationship to see its provenance. Double-click a node to re-centre.</p> : sel.kind === "node" ? (
                  <><h2>{sel.props.name}</h2><p><span className="tag">{sel.label}</span> <Label v={sel.data_label} /> <span className="tag">namespace: {sel.namespace}</span></p>
                    <KV items={Object.entries(sel.props).filter(([k]) => k !== "name").map(([k, v]) => [k, v === null ? "unknown" : String(v)])} /></>
                ) : (
                  <><h2>{sel.rel}</h2><p><Label v={sel.asserted ? "imported" : "inferred"} /></p>
                    <KV items={[["From", sel.src_key], ["To", sel.dst_key], ["Confidence", num(sel.confidence, 2)], ["Observed", when(sel.observed_at)], ["Valid from", when(sel.valid_from)], ["Valid to", sel.valid_to ? when(sel.valid_to) : "open"],
                      ["Inference rule", sel.inference_rule_version ?? "none (asserted)"], ["Projection", sel.provenance?.projection_version]]} /></>
                )}
              </aside>
            </div>
            <details><summary>Relationships as a table ({shown?.edges.length})</summary>
              <Table caption="Graph relationships" rows={shown?.edges ?? []} cols={[
                { h: "From", r: (e: any) => d.nodes.find((n: any) => n.node_key === e.src_key)?.props.name }, { h: "Relationship", r: (e: any) => e.rel },
                { h: "To", r: (e: any) => d.nodes.find((n: any) => n.node_key === e.dst_key)?.props.name }, { h: "Basis", r: (e: any) => <Label v={e.asserted ? "imported" : "inferred"} /> },
                { h: "Confidence", r: (e: any) => num(e.confidence, 2) }, { h: "Observed", r: (e: any) => when(e.observed_at) }]} /></details>
          </>
        )}</Async>
      )}
      {/^(Asset|BusinessService):/.test(root) && <Impact root={root} />}
    </Page>
  );
}

function PathText({ item, nodes }: { item: any; nodes: any[] }) {
  const name = (k: string) => nodes.find((n: any) => n.node_key === k)?.props.name ?? k;
  return <>{item.path.map((k: string, i: number) => <span key={k}>{i > 0 && <span className="muted"> —{item.steps[i - 1].rel}→ </span>}{name(k)}</span>)}</>;
}

function Impact({ root }: { root: string }) {
  const imp = useFetch(`/graph/impact${qs({ node_key: root })}`);
  const services = useFetch(`/graph/nodes${qs({ label: "BusinessService", limit: 200 })}`);
  const [to, setTo] = useState("");
  useEffect(() => setTo(""), [root]);
  const paths = useFetch(to ? `/graph/paths${qs({ from: root, to })}` : null);
  const rel = useFetch(`/graph/relies-on${qs({ node_key: root })}`);
  return (
    <section aria-labelledby="impact-h">
      <h2 id="impact-h">Declared dependents</h2>
      <Async q={imp}>{(d) => (
        <>
          <p className="muted">Business services that declare a dependency on this node, directly or through other services (up to {d.hops} steps). {d.basis}</p>
          {d.truncated && <div className="banner warn">More than {d.limit} services; the list is cut off.</div>}
          {d.services.length === 0 ? <p className="state">No service declares a dependency on this node. That is what the imported inventory says, not proof that nothing depends on it.</p> : (
            <Table caption="Services that depend on this node" rows={d.services} cols={[
              { h: "Service", r: (s: any) => <a href={`#/graph/${encodeURIComponent(s.node_key)}`}>{s.name ?? s.node_key}</a> },
              { h: "Steps away", r: (s: any) => s.distance },
              { h: "Shortest declared path", r: (s: any) => <PathText item={s} nodes={d.nodes} /> },
              { h: "Weakest link confidence", r: (s: any) => num(s.weakest_confidence, 2) },
              { h: "Declared fallback", r: (s: any) => s.only_through_redundant_dependency ? <span className="tag" title="Every declared route to this service passes a dependency declared redundant. Whether the redundancy works is not known here.">only via a redundant dependency</span> : s.only_through_redundant_dependency === null ? <span className="muted" title="The search for a route without a fallback was cut off at its limit.">not established</span> : <span className="muted">none declared</span> }]} />
          )}
        </>
      )}</Async>
      <h2 id="relies-h">What this rests on</h2>
      <Async q={rel}>{(d) => (
        <>
          <p className="muted">{d.basis}</p>
          {d.truncated && <div className="banner warn">The list is cut off at {d.limit} assets or 500 entries per column.</div>}
          {d.assets.length === 0 ? <p className="state">No asset is declared as supporting this service or the services it depends on.</p> : (
            <Table caption="Assets this node rests on" rows={d.assets} cols={[
              { h: "Asset", r: (a: any) => <a href={`#/graph/${encodeURIComponent(a.node_key)}`}>{a.name ?? a.node_key}</a> },
              { h: "Through service", r: (a: any) => a.via_services.length ? a.via_services.map((k: string) => d.services.find((s: any) => s.node_key === k)?.name ?? k).join(", ") : <span className="muted">this asset</span> },
              { h: "Open findings", r: (a: any) => a.open_findings.length === 0 ? <span className="muted">none recorded</span> : a.open_findings.map((f: any) => <span key={f.node_key} className="tag">{f.vulnerability ?? "finding"}{f.kev_listed ? " · KEV flag" : ""}</span>) },
              { h: "Open alerts", r: (a: any) => a.open_alerts.length === 0 ? <span className="muted">none</span> : a.open_alerts.length },
              { h: "Identities declared as authorized", r: (a: any) => a.authorized_identities.length === 0 ? <span className="muted">none declared</span> : a.authorized_identities.map((i: any) => i.name).join(", ") }]} />
          )}
        </>
      )}</Async>
      <div className="filters">
        <label>Declared path from this node to<select value={to} onChange={(e) => setTo(e.target.value)}>
          <option value="">Choose a service…</option>
          {services.data?.items.filter((n: any) => n.node_key !== root).map((n: any) => <option key={n.node_key} value={n.node_key}>{n.props.name}</option>)}</select></label>
      </div>
      {to && <Async q={paths}>{(d) => d.paths.length === 0
        ? <p className="state" role="status">No declared path within {d.hops} steps in this direction. Dependencies nobody declared are not in the graph.</p>
        : <ol aria-label="Declared dependency paths">{d.paths.map((p: any, i: number) => <li key={i}><PathText item={p} nodes={d.nodes} /> <span className="muted">(weakest link confidence {num(p.weakest_confidence, 2)})</span></li>)}</ol>}</Async>}
    </section>
  );
}

export function Risk({ me }: P) {
  const q = useFetch("/risk/assessments");
  const svc = useFetch("/services");
  const [result, setResult] = useState<any>(null);
  const act = useAction();
  const run = (ev: FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    const fd = new FormData(ev.currentTarget);
    act.run(async () => setResult(await api("/risk/scenarios", { method: "POST", body: { name: fd.get("name"), disrupted_service_ids: fd.getAll("services") } })));
  };
  return (
    <Page title="Risk and simulation" sub="Explainable priority scores and what-if dependency scenarios.">
      <Async q={q} empty="No assessments. Scores are computed for open and candidate findings.">{(d) => (
        <>
          <div className="banner">{d.model.disclaimer} Model {d.model.version}; weights: {Object.entries(d.model.weights).map(([k, w]) => `${k} ${w}`).join(", ")}.</div>
          <Table caption="Risk assessments" rows={d.items} cols={[
            { h: "Priority", r: (r: any) => r.score === null ? <span className="muted">no score</span> : <strong>{r.score}</strong> },
            { h: "Asset", r: (r: any) => r.asset_name }, { h: "Vulnerability", r: (r: any) => <><code>{r.vulnerability}</code> <Label v={r.vulnerability_namespace} /> {r.kev_flag && <span className="tag s-high">KEV flag</span>}</> },
            { h: "Components (0–1)", r: (r: any) => <table className="mini"><tbody>{Object.entries(r.components).map(([k, v]) => <tr key={k}><th scope="row">{k}</th><td>{v === null ? <span className="muted">missing</span> : num(v, 2)}</td></tr>)}</tbody></table> },
            { h: "Coverage", r: (r: any) => <>{num(r.coverage * 100, 0)}% {r.control_gap_stale && <span className="tag st st-stale" title="Evidence behind the control gap has expired; a recomputation is queued.">control gap out of date</span>}</> }, { h: "Uncertainty", r: (r: any) => <State v={r.uncertainty} /> },
            { h: "Explanation", r: (r: any) => <span className="small">{r.explanation}</span>, w: "30%" }, { h: "Computed", r: (r: any) => when(r.computed_at) }]} />
        </>
      )}</Async>
      <h2>Dependency scenario</h2>
      <Async q={svc} empty="No business services imported.">{(d) => (
        ["analyst", "tenant_admin"].includes(me.user.role) ? (
          <form className="card form" onSubmit={run}>
            <label>Scenario name<input name="name" required minLength={3} defaultValue="Service disruption what-if" /></label>
            <label>Disrupted services<select name="services" multiple required size={Math.min(6, Math.max(2, d.items.length))}>{d.items.map((s: any) => <option key={s.id} value={s.id}>{s.name}</option>)}</select></label>
            <button className="primary" disabled={act.busy}>Simulate</button>
          </form>
        ) : <p className="muted">Your role cannot run scenarios.</p>
      )}</Async>
      {act.status}
      {result && (
        <div className="card" aria-live="polite">
          <h3>{result.name}</h3><p className="small">{result.disclaimer} {result.recommended_investigation}</p>
          {(["with_redundancy", "without_redundancy"] as const).map((k) => (
            <div key={k}><h4>{k.replace(/_/g, " ")}: {result[k].disrupted_count} disrupted, {result[k].degraded_count} degraded</h4>
              <Table caption={k} rows={result[k].affected} cols={[{ h: "Service", r: (a: any) => a.name }, { h: "Impact", r: (a: any) => <State v={a.impact} /> }, { h: "Depth", r: (a: any) => a.depth },
                { h: "Path", r: (a: any) => a.path_names.join(" → ") }, { h: "Confidence", r: (a: any) => num(a.confidence, 2) }]} /></div>))}
          <ul className="small muted">{result.with_redundancy.assumptions.map((a: string) => <li key={a}>{a}</li>)}</ul>
        </div>
      )}
      <OutageSimulation me={me} />
    </Page>
  );
}

export function Connectors({ me }: P) {
  const q = useFetch("/connectors");
  const act = useAction();
  const sync = (id: string) => act.run(async () => { const r = await api(`/connectors/${id}/sync`, { method: "POST" }); q.reload(); return `${id}: ${r.status} (dataset ${r.dataset_version}).`; });
  return (
    <Page title="Connectors" sub="All connectors are read-only. Status distinguishes planned, fixture-only and live-validated sources.">
      {act.status}
      <Async q={q}>{(d) => (
        <>
          <h2>Reference feeds</h2>
          <Table caption="Reference feeds" rows={d.feeds} cols={[
            { h: "Source", r: (f: any) => f.title }, { h: "Data", r: (f: any) => <Label v={f.data_classification} /> }, { h: "Integration status", r: (f: any) => <State v={f.integration_status} /> },
            { h: "Mode", r: (f: any) => f.mode }, { h: "Freshness", r: (f: any) => <><State v={f.freshness} />{f.age_hours !== null && f.freshness_slo_hours && <span className="muted small"> {f.age_hours} h old, SLO {f.freshness_slo_hours} h</span>}</> },
            { h: "Dataset", r: (f: any) => f.dataset ? <>{f.dataset.dataset_version} · {f.dataset.record_count} records<br /><code title={f.dataset.sha256}>{short(f.dataset.sha256, 12)}</code></> : "never loaded" },
            { h: "License", r: (f: any) => <span className="small">{f.license}</span> },
            { h: "", r: (f: any) => me.user.role === "tenant_admin" ? <button disabled={act.busy} onClick={() => sync(f.connector_id)}>Sync</button> : null }]} />
          <h2>Tenant imports</h2>
          <Table caption="Import connectors" rows={d.imports} cols={[{ h: "Connector", r: (c: any) => c.title }, { h: "Integration status", r: (c: any) => <State v={c.integration_status} /> },
            { h: "Last job", r: (c: any) => c.last_job ? `${c.last_job.status}: ${c.last_job.accepted} accepted, ${c.last_job.quarantined} quarantined (${when(c.last_job.finished_at)})` : "never run" }]} />
          <h2>Planned integrations (not implemented)</h2>
          <Table caption="Planned integrations" rows={[...d.planned].sort((a: any, b: any) => a.priority - b.priority)} cols={[{ h: "Priority", r: (t: any) => t.priority }, { h: "Tool", r: (t: any) => t.name }, { h: "Purpose", r: (t: any) => t.purpose }, { h: "Status", r: (t: any) => <State v={t.integration_status} /> }, { h: "Notes", r: (t: any) => t.notes }]} />
        </>
      )}</Async>
    </Page>
  );
}

export function Audit(_: P) {
  const [f, setF] = useSession("audit", { action: "" });
  const q = useFetch(`/audit${qs(f)}`);
  // The server checks a bounded number of entries per request; follow next_after_seq until it is complete or broken.
  // A continued reply never says "ok" by itself: the pass is concluded here, having followed every window from the start.
  const [v, setV] = useState<{ data?: any }>({});
  useEffect(() => {
    let live = true;
    (async () => {
      let entries = 0, after: number | null = null;
      for (;;) {
        const r: any = await api(`/audit/verify${after === null ? "" : `?after_seq=${after}`}`);
        entries += r.entries;
        if (!live) return;
        const ok = r.ok === false ? false : r.complete ? true : null;
        setV({ data: { ...r, ok, entries } });
        if (ok !== null || r.next_after_seq === null) return;
        after = r.next_after_seq;
      }
    })().catch(() => live && setV({}));
    return () => { live = false; };
  }, []);
  const an = useFetch("/audit/anchors");
  return (
    <Page title="Audit" sub="Append-only, hash-chained record of decisions and changes for this tenant.">
      {v.data && <div className={`banner ${v.data.ok ? "ok" : v.data.ok === null ? "" : "error"}`} role="status">{v.data.ok ? `Hash chain verified across ${v.data.entries} entries.` : v.data.ok === null ? `Checking the hash chain: ${v.data.entries} entries so far, more to go. Not verified yet.` : `Hash chain broken at sequence ${v.data.broken_at_seq}.`} The chain detects some tampering; it does not make storage immutable.</div>}
      {an.data && <div className={`banner ${an.data.ok === false ? "error" : an.data.ok ? "ok" : ""}`} role="status" data-testid="audit-anchors">
        {!an.data.configured ? "Anchors outside the database: not configured, so a rewritten or shortened log would still verify above."
          : an.data.anchors === 0 ? "Anchors outside the database: none written yet for this tenant. That is not a pass."
          : an.data.ok === null ? `Anchors outside the database: all ${an.data.anchors} match the log, but this request rehashed only the first ${an.data.chain.entries} entries of the chain. Not a pass by itself: see the chain check above.`
          : an.data.ok ? `Anchors outside the database: all ${an.data.anchors} match the log. Latest covers ${an.data.latest.entries} entries (${when(an.data.latest.anchored_at)}); ${an.data.entries_after_latest} newer entries are not covered yet.`
          : `Anchors outside the database: ${an.data.problems.length} problem(s), first: ${an.data.problems[0].problem}${an.data.problems[0].seq ? ` at sequence ${an.data.problems[0].seq}` : ""}. ${["unreadable", "signature_invalid", "anchor_file_edited", "other_tenant", "out_of_order"].includes(an.data.problems[0].problem) ? "This problem is in the anchor file, not necessarily in the log." : "The log no longer matches what was recorded."}`}
        {an.data.configured && an.data.signatures_checked === false && " The anchors' HMACs were not checked (no key configured), so an edited anchor file would not be noticed."}
        {an.data.configured && <> {an.data.note}</>}
      </div>}
      <div className="filters"><label>Action starts with<input value={f.action} onChange={(e) => setF({ action: e.target.value })} placeholder="e.g. plan." /></label></div>
      <Async q={q} empty="No audit entries match.">{(d) => (
        <Table caption="Audit log" rows={d.items} cols={[
          { h: "Seq", r: (a: any) => a.seq }, { h: "When", r: (a: any) => when(a.at) }, { h: "Actor", r: (a: any) => a.actor_email ?? <span className="muted">system</span> },
          { h: "Action", r: (a: any) => <code>{a.action}</code> }, { h: "Decision", r: (a: any) => <State v={a.decision} /> }, { h: "Object", r: (a: any) => <>{a.object_type} <code>{short(a.object_id)}</code></> },
          { h: "Reason", r: (a: any) => <span className="small">{a.reason}</span>, w: "28%" }, { h: "Policy", r: (a: any) => a.policy_version ?? "—" }, { h: "Entry hash", r: (a: any) => <code title={a.entry_hash}>{short(a.entry_hash, 10)}</code> }]} />
      )}</Async>
    </Page>
  );
}

export function Capabilities(_: P) {
  const q = useFetch("/capabilities");
  const [f, setF] = useSession("caps", { phase: "", status: "", q: "" });
  return (
    <Page title="Capability registry" sub="All 100 proposed capability areas with their real status. Planned means not implemented.">
      <Async q={q}>{(d) => {
        const items = d.items.filter((c: any) => (!f.phase || c.phase === f.phase) && (!f.status || c.status === f.status) && (!f.q || `${c.name} ${c.domain}`.toLowerCase().includes(f.q.toLowerCase())));
        const counts: Record<string, number> = {};
        d.items.forEach((c: any) => (counts[c.status] = (counts[c.status] ?? 0) + 1));
        return (
          <>
            <div className="banner">{d.note} Current totals: {Object.entries(counts).map(([k, n]) => `${n} ${k}`).join(", ")}.</div>
            <div className="filters">
              <label>Search<input type="search" value={f.q} onChange={(e) => setF({ ...f, q: e.target.value })} /></label>
              <label>Phase<select value={f.phase} onChange={(e) => setF({ ...f, phase: e.target.value })}><option value="">All</option>{["P1", "P2", "P3", "P4"].map((p) => <option key={p}>{p}</option>)}</select></label>
              <label>Status<select value={f.status} onChange={(e) => setF({ ...f, status: e.target.value })}><option value="">All</option>{d.status_values.map((s: string) => <option key={s}>{s}</option>)}</select></label>
            </div>
            {items.length === 0 ? <p className="state">No capabilities match these filters.</p> : (
              <Table caption="Capabilities" rows={items} cols={[
                { h: "ID", r: (c: any) => c.id }, { h: "Capability", r: (c: any) => <>{c.name}<br /><span className="muted small">{c.domain}</span></> }, { h: "Phase", r: (c: any) => c.phase },
                { h: "Status", r: (c: any) => <State v={c.status} /> }, { h: "Acceptance criterion", r: (c: any) => <span className="small">{c.acceptance_criterion}</span> },
                { h: "Tests", r: (c: any) => c.acceptance_tests.join(", ") || "—" }, { h: "Known limitations", r: (c: any) => <span className="small">{c.limitations || "—"}</span>, w: "26%" }]} />)}
          </>
        );
      }}</Async>
    </Page>
  );
}

function Retention({ admin }: { admin: boolean }) {
  const act = useAction();
  const cur = useFetch("/admin/retention");
  const [preview, setPreview] = useState<any>(null);
  const [holdReason, setHoldReason] = useState("");
  const setHold = (active: boolean) => act.run(async () => {
    await api("/admin/retention/legal-hold", { method: "PUT", body: { active, reason: holdReason } });
    cur.reload(); setPreview(null); setHoldReason("");
    return active ? "Legal hold placed. The retention job deletes nothing for this tenant until it is released." : "Legal hold released. The retention periods apply again.";
  });
  const kinds: [string, string, string][] = [["events_days", "Events (days after import)", "events"], ["exports_days", "Evidence and compliance exports (days)", "exports"], ["quarantine_resolved_days", "Resolved quarantine records (days)", "quarantine"]];
  const save = (ev: FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    const fd = new FormData(ev.currentTarget);
    const body = Object.fromEntries(kinds.map(([k]) => [k, fd.get(k) ? Number(fd.get(k)) : null]));
    act.run(async () => { await api("/admin/retention", { method: "PUT", body }); cur.reload(); setPreview(null); return "Retention periods saved. Nothing is deleted until the scheduled retention job runs."; });
  };
  return (
    <div className="card"><h2>Data retention</h2>
      <Async q={cur}>{(d) => (
        <>
          <p className="small">{d.note} {d.schedule_note}</p>
          {d.legal_hold && <p role="status"><strong>Legal hold in place</strong> since {new Date(d.legal_hold_at).toLocaleString()}: nothing is deleted. Reason given: {d.legal_hold_reason}</p>}
          <KV items={[...kinds.map(([k, label]): [string, string] => [label, d[k] === null ? "kept (no period set)" : `${d[k]} days${d.legal_hold ? " (suspended by the legal hold)" : ""}`]),
            ["Last run that could delete", d.last_run_at ? `${new Date(d.last_run_at).toLocaleString()}: ${Object.entries(d.last_run?.deleted ?? {}).map(([k, v]) => `${v} ${k}`).join(", ")}${d.last_run?.more_remaining?.length ? "; more remained" : ""}` : "never"]]} />
          {admin && (
            <form className="inline" onSubmit={save} key={d.version}>
              {kinds.map(([k, label]) => <label key={k}>{label}<input name={k} type="number" min={d.minimum_days[k]} max={3650} defaultValue={d[k] ?? ""} placeholder="keep" /></label>)}
              <button disabled={act.busy}>Save periods</button>
              <button type="button" disabled={act.busy} onClick={() => act.run(async () => { setPreview(await api("/admin/retention/preview")); })}>Preview what is due</button>
            </form>
          )}
          {admin && (
            <form className="inline" onSubmit={(e) => { e.preventDefault(); setHold(!d.legal_hold); }}>
              <label>{d.legal_hold ? "Reason for releasing the legal hold" : "Reason for a legal hold"}<input value={holdReason} onChange={(e) => setHoldReason(e.target.value)} minLength={10} maxLength={500} required placeholder="At least 10 characters; recorded in the audit log" /></label>
              <button disabled={act.busy}>{d.legal_hold ? "Release legal hold" : "Place legal hold"}</button>
            </form>
          )}
          {act.status}
          {preview?.note && <p className="small">{preview.note}</p>}
          {preview && <Table caption="Retention preview" rows={kinds.map(([, label, key]) => ({ id: key, label, ...preview.kinds[key] }))} cols={[
            { h: "Kind", r: (x: any) => x.label }, { h: "Period", r: (x: any) => (x.enabled ? `${x.days} days` : "kept") },
            { h: "Due for deletion now", r: (x: any) => (x.enabled ? `${x.due}${x.more_than_one_run ? " or more" : ""}` : "—") },
            { h: "Kept regardless", r: (x: any) => (x.kept_as_alert_evidence !== undefined ? `${x.kept_as_alert_evidence} event(s) an alert was built on` : x.unresolved_never_deleted ? "unresolved records" : "—") }]} />}
        </>
      )}</Async>
    </div>
  );
}

export function Settings({ me }: P) {
  const act = useAction();
  const users = useFetch(me.user.role === "tenant_admin" ? "/admin/users" : null);
  const stop = (active: boolean) => act.run(async () => { await api("/admin/emergency-stop", { method: "POST", body: { active } }); window.location.reload(); });
  return (
    <Page title="Settings">
      {act.status}
      <div className="card"><h2>Session</h2>
        <KV items={[["User", me.user.email], ["Role", me.user.role], ["Tenant", `${me.tenant.name} (${me.tenant.slug})`], ["Environment", me.environment]]} />
        <button disabled={act.busy} onClick={() => act.run(async () => { await api("/auth/revoke-tokens", { method: "POST" }); window.location.reload(); })}>Sign out everywhere (revoke my tokens)</button></div>
      <div className="card"><h2>Emergency stop</h2>
        <p>Status: <State v={me.tenant.emergency_stop ? "active" : "inactive"} />. When active, every external action is denied by policy, independently of any model or workflow. The MVP has no external actions, so this currently only changes the recorded denial reason.</p>
        {me.user.role === "tenant_admin" ? <button disabled={act.busy} onClick={() => stop(!me.tenant.emergency_stop)}>{me.tenant.emergency_stop ? "Deactivate" : "Activate"} emergency stop</button> : <p className="muted">Only a tenant administrator can change this.</p>}</div>
      {users.data && <div className="card"><h2>Users</h2><Table caption="Users" rows={users.data.items} cols={[{ h: "Email", r: (u: any) => u.email }, { h: "Role", r: (u: any) => u.role }, { h: "Status", r: (u: any) => <State v={u.status} /> }]} /></div>}
      <Retention admin={me.user.role === "tenant_admin"} />
      <div className="card"><h2>Not available yet</h2><p className="small">OIDC sign-in and real model providers are planned and not implemented. See the capability registry and IMPLEMENTATION_STATUS.md.</p></div>
    </Page>
  );
}
