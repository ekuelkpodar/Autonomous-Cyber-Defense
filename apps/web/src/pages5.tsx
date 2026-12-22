import { FormEvent, useState } from "react";
import type { Me } from "./App";
import { api, download } from "./api";
import { Async, ErrorBox, KV, Page, State, Table, num, short, useAction, useFetch, useSession, when } from "./ui";

type P = { me: Me; arg?: string };
const CAN_EXPORT = ["analyst", "auditor", "tenant_admin"];

export function Ontology({ me }: P) {
  const list = useFetch("/ontologies");
  const [sel, setSel] = useSession("ontology.module", "core");
  const [tab, setTab] = useSession("ontology.tab", "classes");
  const mod = useFetch(`/ontologies/${sel}`);
  const maps = useFetch("/semantic/mappings");
  const val = useFetch("/semantic/validate");
  const [q, setQ] = useState("");
  const [err, setErr] = useState<Error | null>(null);
  const hit = (t: any) => !q || `${t.curie} ${t.label ?? ""} ${t.comment ?? ""}`.toLowerCase().includes(q.toLowerCase());
  const get = (format: string, ext: string) => download(`/semantic/export?format=${format}`, `acip-${me.tenant.slug}.${ext}`).then(() => setErr(null), setErr);
  return (
    <Page title="Ontology explorer" sub="The vocabulary this platform uses to describe your records as RDF, and whether your records fit it.">
      <Async q={list}>{(d) => (
        <>
          <div className="banner" role="note">{d.note}</div>
          <Table caption="Ontology modules" rows={d.items} selected={sel} onRow={(m: any) => setSel(m.id)} cols={[
            { h: "Module", r: (m: any) => <><strong>{m.title}</strong><br /><code className="small">{m.namespace}</code></> },
            { h: "Version", r: (m: any) => m.version }, { h: "Status", r: (m: any) => <State v={m.status} /> },
            { h: "Classes", r: (m: any) => m.classes }, { h: "Properties", r: (m: any) => m.properties }, { h: "Shapes", r: (m: any) => m.shapes },
            { h: "File digest", r: (m: any) => <code title={m.sha256}>{short(m.sha256, 12)}</code> },
            { h: "Description", r: (m: any) => <span className="small">{m.description}</span>, w: "34%" }]} />
        </>
      )}</Async>

      <h2>Your records as RDF</h2>
      <Async q={val}>{(v) => (
        <div data-testid="semantic-validation">
          <div className={`banner ${v.conforms === true ? "ok" : v.conforms === false ? "error" : "warn"}`} role="status">
            {!v.validated ? `Not validated: the export has ${v.triples} triples, over the limit of ${v.limit} for a request. That is not a pass; an operator can validate it with scripts/rdf_export.py.`
              : v.conforms ? `All ${v.triples} triples conform to the ${v.shapes} shapes.`
              : `${v.result_count} shape violation(s) in ${v.triples} triples.`} {v.note}
          </div>
          <KV items={[
            ["Records", Object.entries(v.entities).map(([k, n]) => `${n} ${k}`).join(", ")],
            ["Relationships", Object.entries(v.relationships).map(([k, n]) => `${n} ${k.replace(/_/g, " ")}`).join(", ")],
            ["Content digest", <code title="SHA-256 over sorted N-Triples; the same for every format">{v.content_sha256}</code>],
            ["Mapping", v.mapping_version], ["Checked", when(v.checked_at)]]} />
          {v.results.length > 0 && <Table caption="Shape violations" rows={v.results.map((r: any, i: number) => ({ ...r, id: String(i) }))} cols={[
            { h: "Shape", r: (r: any) => <code>{r.shape}</code> }, { h: "Property", r: (r: any) => <code>{r.path ?? "—"}</code> },
            { h: "Record", r: (r: any) => <code className="small">{r.focus}</code> }, { h: "What is wrong", r: (r: any) => r.message, w: "40%" }]} />}
          {CAN_EXPORT.includes(me.user.role) ? (
            <p className="actions">Download: <button onClick={() => get("turtle", "ttl")}>Turtle</button> <button onClick={() => get("json-ld", "jsonld")}>JSON-LD</button> <button onClick={() => get("nt", "nt")}>N-Triples</button> <span className="muted small">Each download is recorded in the audit log.</span></p>
          ) : <p className="muted small">Your role can view this page but cannot download the export.</p>}
          {err && <ErrorBox error={err} />}
        </div>
      )}</Async>
      <BackgroundValidation me={me} />

      <h2>Module: {sel}</h2>
      <div className="filters">
        <label>View<select value={tab} onChange={(e) => setTab(e.target.value)}><option value="classes">Classes</option><option value="properties">Properties</option><option value="concepts">Controlled vocabularies</option><option value="mapping">Mapping from records</option></select></label>
        <label>Search<input type="search" value={q} onChange={(e) => setQ(e.target.value)} /></label>
      </div>
      {tab !== "mapping" && <Async q={mod}>{(m) => {
        const rowsOf = (m[tab] as any[]).filter(hit).map((t) => ({ ...t, id: t.curie }));
        if (rowsOf.length === 0) return <p className="state">{m[tab].length === 0 ? `This module defines no ${tab === "concepts" ? "controlled vocabulary" : tab}.` : "Nothing matches the search."}</p>;
        return tab === "classes" ? (
          <Table caption="Classes" rows={rowsOf} cols={[{ h: "Class", r: (t: any) => <code>{t.curie}</code> }, { h: "Label", r: (t: any) => t.label }, { h: "Subclass of", r: (t: any) => t.subclass_of.join(", ") || "—" }, { h: "Meaning", r: (t: any) => <span className="small">{t.comment}</span>, w: "50%" }]} />
        ) : tab === "properties" ? (
          <Table caption="Properties" rows={rowsOf} cols={[{ h: "Property", r: (t: any) => <code>{t.curie}</code> }, { h: "Kind", r: (t: any) => t.kind }, { h: "Domain", r: (t: any) => t.domain.join(", ") }, { h: "Range", r: (t: any) => t.range.join(", ") }, { h: "Meaning", r: (t: any) => <span className="small">{t.comment}</span>, w: "44%" }]} />
        ) : (
          <Table caption="Controlled vocabularies" rows={rowsOf} cols={[{ h: "Concept", r: (t: any) => <code>{t.curie}</code> }, { h: "Label", r: (t: any) => t.label }, { h: "Scheme", r: (t: any) => t.scheme }, { h: "Meaning", r: (t: any) => <span className="small">{t.comment ?? "—"}</span>, w: "50%" }]} />
        );
      }}</Async>}
      {tab === "mapping" && <Async q={maps}>{(d) => (
        <>
          <p className="muted small">Mapping {d.version}. Each relationship keeps the kind of claim it is; nothing here is exported as observed or verified. Not mapped yet: {d.not_mapped.join(", ")}.</p>
          <Table caption="Record kinds" rows={d.entities.map((e: any) => ({ ...e, id: e.kind }))} cols={[
            { h: "Record", r: (e: any) => e.kind }, { h: "Table", r: (e: any) => <code>{e.table}</code> }, { h: "Class", r: (e: any) => <code>{e.class}</code> },
            { h: "Scope", r: (e: any) => e.scope }, { h: "Kind of claim", r: (e: any) => (e.assertion_kind ? <code>{e.assertion_kind}</code> : "record") }, { h: "Properties", r: (e: any) => <span className="small">{e.fields.map((f: any) => f.property).concat(e.links.map((l: any) => l.property)).join(", ")}</span>, w: "40%" },
            { h: "Note", r: (e: any) => <span className="small">{e.note || "—"}</span> }]} />
          <Table caption="Relationships" rows={d.relationships.map((r: any) => ({ ...r, id: r.name }))} cols={[
            { h: "Relationship", r: (r: any) => <code>{r.predicate}</code> }, { h: "From", r: (r: any) => r.from }, { h: "To", r: (r: any) => r.to },
            { h: "Kind of claim", r: (r: any) => <code>{r.assertion_kind}</code> }, { h: "Table", r: (r: any) => <code>{r.table}</code> }, { h: "Note", r: (r: any) => <span className="small">{r.note || "—"}</span>, w: "34%" }]} />
        </>
      )}</Async>}
    </Page>
  );
}

const nodeName = (n: any) => <><strong>{n.name}</strong> <span className="muted small">{n.kind}</span></>;

export function Network(_: P) {
  const q = useFetch("/network/analysis?top=10");
  const [sel, setSel] = useSession("network.measure", "transitive_dependents");
  return (
    <Page title="Dependency network" sub="The shape of the dependencies you declared between business services and the assets that support them.">
      <Async q={q}>{(d) => {
        const st = d.structure;
        const m = d.measures.find((x: any) => x.id === sel) ?? d.measures[0];
        return (
          <>
            <div className="banner" role="note">{d.caution}</div>
            {d.snapshot.nodes === 0 ? <p className="state">No dependencies are declared yet. Import an inventory with services to see this page.</p> : (
              <>
                <div data-testid="network-structure">
                  <KV items={[
                    ["Nodes", `${st.nodes} (${Object.entries(d.snapshot.nodes_by_kind).map(([k, v]) => `${v} ${k}`).join(", ")})`],
                    ["Relationships", `${st.edges}; ${d.snapshot.edge_direction}`],
                    ["Separate groups", st.components.count],
                    ["Dependency cycles", st.dependency_cycles.count],
                    ["Cut points", st.cut_points.count],
                    ["Longest chain", st.longest_chain.computed ? `${st.longest_chain.length} step(s): ${st.longest_chain.items.map((n: any) => n.name).join(" → ")}` : "Not defined while a dependency cycle exists"],
                    ["Counting no declared fallback", st.without_fallback.relationships_left_out === 0 ? "No dependency is declared redundant, so nothing changes"
                      : <span title={st.without_fallback.meaning}>{st.without_fallback.relationships_left_out} redundant relationship(s) left out: {st.without_fallback.components} separate group(s), {st.without_fallback.cut_points.count} cut point(s){st.without_fallback.cut_points.items.filter((n: any) => !n.also_with_fallbacks).length > 0 && <> ({st.without_fallback.cut_points.items.filter((n: any) => !n.also_with_fallbacks).map((n: any) => n.name).join(", ")} only because the other connections are declared fallbacks)</>}. Redundancy is as declared.</span>],
                    ["Assets supporting no service", `${d.snapshot.unlinked_assets} (left out)`],
                    ["Snapshot", <code title={d.snapshot.sha256}>{short(d.snapshot.sha256, 12)}</code>],
                  ]} />
                </div>
                {st.dependency_cycles.count > 0 && (
                  <div className="banner warn" role="status">
                    {st.dependency_cycles.count} dependency cycle(s): {st.dependency_cycles.items.map((c: any[]) => c.map((n) => n.name).join(" ↔ ")).join("; ")}. {st.dependency_cycles.meaning}
                  </div>
                )}
                {st.cut_points.count > 0 && (
                  <>
                    <h2>Cut points</h2>
                    <p className="muted small">{st.cut_points.meaning} ({st.cut_points.algorithm})</p>
                    <Table caption="Cut points" rows={st.cut_points.items} cols={[{ h: "Node", r: nodeName }, { h: "Identifier", r: (n: any) => <code>{n.external_id}</code> }, { h: "Criticality", r: (n: any) => n.criticality ?? "—" }]} />
                  </>
                )}
                <h2>Measures</h2>
                <div className="filters">
                  <label>Measure<select value={m.id} onChange={(e) => setSel(e.target.value)}>
                    {d.measures.map((x: any) => <option key={x.id} value={x.id}>{x.title}</option>)}
                  </select></label>
                </div>
                <p data-testid="network-declaration" className="muted small">
                  {m.meaning} Computed by {m.algorithm} ({m.library}), {m.directed ? "using direction" : "ignoring direction"}, unweighted, {m.exact ? "exact" : "computed by iteration to the stated tolerance, not sampled"}
                  {Object.keys(m.parameters).length > 0 && `; ${Object.entries(m.parameters).map(([k, v]) => `${k} ${v}`).join(", ")}`}.
                </p>
                {!m.computed ? <div className="banner warn" role="status">Not computed: the network has more than {m.max_nodes} nodes, the limit for this measure. Nothing was sampled or estimated.</div>
                  : m.top.length === 0 ? <p className="state">Every node has the value 0 for this measure.</p>
                  : <Table caption={m.title} rows={m.top} cols={[{ h: "Node", r: nodeName }, { h: "Identifier", r: (n: any) => <code>{n.external_id}</code> }, { h: "Criticality", r: (n: any) => n.criticality ?? "—" }, { h: m.title, r: (n: any) => n.value }]} />}
              </>
            )}
          </>
        );
      }}</Async>
    </Page>
  );
}

const pct = (v: number) => `${num(v * 100, 1)}%`;

export function OutageSimulation({ me }: { me: Me }) {
  const runs = useFetch("/simulations?limit=10");
  const assets = useFetch("/assets?limit=200");
  const [result, setResult] = useState<any>(null);
  const [cmp, setCmp] = useState<any>(null);
  const act = useAction();
  const run = (ev: FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    const fd = new FormData(ev.currentTarget);
    act.run(async () => {
      setResult(await api("/simulations/outage", { method: "POST", body: {
        name: fd.get("name"), asset_failure_probability: Number(fd.get("p")) / 100, trials: Number(fd.get("trials")), seed: Number(fd.get("seed")),
        protected_asset_ids: fd.getAll("protected"), protection_effectiveness: Number(fd.get("eff")) / 100 } }));
      runs.reload();
    });
  };
  const [ranking, setRanking] = useState<any>(null);
  const [costError, setCostError] = useState("");
  const rankOptions = (form: HTMLFormElement | null) => {
    if (!form || !form.reportValidity()) return;
    const fd = new FormData(form);
    // One line per asset: external id, assumed cost, and optionally how well protection works there (%).
    const byExternal = new Map((assets.data?.items ?? []).map((a: any) => [a.external_id, a.id]));
    const cost: Record<string, number> = {}, eff: Record<string, number> = {};
    for (const line of String(fd.get("costs") ?? "").split("\n").map((l) => l.trim()).filter(Boolean)) {
      const [ext, c, e] = line.split(",").map((x) => x.trim());
      const id = byExternal.get(ext) as string | undefined;
      if (!id || (c !== "" && !(Number(c) > 0)) || (e !== undefined && e !== "" && !(Number(e) >= 0 && Number(e) <= 100))) {
        setCostError(`Not understood: "${line}". Use: external id, cost, effectiveness % (the last is optional).`);
        return;
      }
      if (c !== "") cost[id] = Number(c);
      if (e !== undefined && e !== "") eff[id] = Number(e) / 100;
    }
    setCostError("");
    act.run(async () => {
      setRanking(await api("/simulations/protection-options", { method: "POST", body: {
        assumed_cost_by_asset: cost, protection_effectiveness_by_asset: eff, order_by: fd.get("order_by"), cost_budget: fd.get("budget") ? Number(fd.get("budget")) : null,
        name: `${fd.get("name")} (ranking)`, asset_failure_probability: Number(fd.get("p")) / 100, trials: Number(fd.get("trials")), seed: Number(fd.get("seed")),
        protection_effectiveness: Number(fd.get("eff")) / 100, set_size: Number(fd.get("set_size")), greedy_steps: Number(fd.get("greedy")) } }));
      runs.reload();
    });
  };
  const open = (r: any) => act.run(async () => { const d = await api(`/simulations/${r.id}`); setResult(d.result.services ? { ...d.result, name: d.name, network_unchanged: d.network_unchanged, covers_redundancy: d.network_check_covers_redundancy } : null); });
  return (
    <>
      <h2>Random outage what-if</h2>
      <p className="muted small">Each trial takes every asset down independently with the chance you enter, then follows the declared dependencies. The chance is your assumption, not an estimate.</p>
      {["analyst", "tenant_admin"].includes(me.user.role) ? (
        <form className="card form" onSubmit={run}>
          <label>Run name<input name="name" required minLength={3} defaultValue="Random asset outage what-if" /></label>
          <label>Chance that an asset is down (%)<input name="p" type="number" min={0} max={100} step={0.1} defaultValue={5} required /></label>
          <label>Trials<input name="trials" type="number" min={1} max={10000} defaultValue={1000} required /></label>
          <label>Seed<input name="seed" type="number" min={0} defaultValue={1} required /></label>
          <label>Assets assumed protected (never down in this run)<select name="protected" multiple size={Math.min(5, Math.max(2, assets.data?.items?.length ?? 2))}>
            {(assets.data?.items ?? []).map((a: any) => <option key={a.id} value={a.id}>{a.name}</option>)}</select></label>
          <label>How well protection works (%)<input name="eff" type="number" min={0} max={100} step={1} defaultValue={100} required /></label>
          <label>Ranking compares<select name="set_size" defaultValue="1"><option value="1">single assets</option><option value="2">pairs of assets</option></select></label>
          <label>Ranking: greedy steps (0 for none)<input name="greedy" type="number" min={0} max={5} defaultValue={0} required /></label>
          <label>Ranking: your assumed cost per asset (optional; one line each: external id, cost, effectiveness %)
            <textarea name="costs" rows={3} placeholder="demo-idp-01, 5, 50" /></label>
          <label>Ranking ordered by<select name="order_by" defaultValue="reduction"><option value="reduction">reduction</option>
            <option value="reduction_per_cost">reduction per unit of your assumed cost (needs a cost for every asset)</option></select></label>
          <label>Ranking: budget in your cost unit (optional; needs a cost for every asset)<input name="budget" type="number" min={0} step="any" /></label>
          {costError && <div className="banner" role="alert">{costError}</div>}
          <button className="primary" disabled={act.busy}>Run what-if</button>
          <button type="button" disabled={act.busy} onClick={(e) => rankOptions(e.currentTarget.form)}>Rank protections</button>
        </form>
      ) : <p className="muted">Your role cannot run simulations.</p>}
      {act.status}
      {result && (
        <div className="card" aria-live="polite" data-testid="outage-result">
          <h3>{result.name}</h3>
          <p className="small">{result.disclaimer} {result.trials} trials, seed {result.seed}, model {result.model_version}, network snapshot <code title={result.snapshot.sha256}>{short(result.snapshot.sha256, 12)}</code>
            {result.network_unchanged === false && <> <span className="tag st st-stale">the network has changed since this run</span></>}.
            {result.covers_redundancy === false && <> This run was recorded before the snapshot covered the redundancy flag, so a dependency since marked or unmarked as redundant does not show here.</>}</p>
          <p>Services down per trial: mean {num(result.services_down.mean, 2)}, median {result.services_down.p50}, 95th percentile {result.services_down.p95}, most {result.services_down.max}; none down in {result.services_down.trials_with_none_down} of {result.trials} trials.</p>
          <Table caption="Services in the what-if" rows={result.services} cols={[
            { h: "Service", r: (s: any) => s.name }, { h: "Criticality", r: (s: any) => s.criticality ?? "—" },
            { h: "Down in trials", r: (s: any) => `${pct(s.p_down)} (${pct(s.p_down_interval[0])} to ${pct(s.p_down_interval[1])})` },
            { h: "Degraded in trials", r: (s: any) => pct(s.p_degraded) }]} />
          <p className="small muted">{result.interval}.</p>
          <ul className="small muted">{result.assumptions.map((a: string) => <li key={a}>{a}</li>)}</ul>
        </div>
      )}
      <h3>Compare two recorded runs</h3>
      <Async q={runs} empty="Run two what-ifs to compare them.">{(d) => {
        const outages = d.items.filter((r: any) => String(r.model_version).startsWith("dependency-outage-montecarlo-"));
        if (outages.length < 2) return <p className="state">Run two random-outage what-ifs to compare them.</p>;
        const go = (ev: FormEvent<HTMLFormElement>) => {
          ev.preventDefault();
          const fd = new FormData(ev.currentTarget);
          act.run(async () => setCmp(await api(`/simulations/compare?a=${fd.get("a")}&b=${fd.get("b")}`)));
        };
        const opts = outages.map((r: any) => <option key={r.id} value={r.id}>{r.name} ({when(r.created_at)})</option>);
        return (
          <form className="card form" onSubmit={go}>
            <label>Run A<select name="a" defaultValue={outages[1].id}>{opts}</select></label>
            <label>Run B<select name="b" defaultValue={outages[0].id}>{opts}</select></label>
            <button disabled={act.busy}>Compare</button>
          </form>
        );
      }}</Async>
      {ranking && (
        <div className="card" aria-live="polite" data-testid="protection-ranking">
              <h3>{ranking.name}</h3>
              <div className="banner" role="note">{ranking.disclaimer}</div>
              <p className="muted small">{ranking.options.some((o: any) => o.asset_ids.length > 1) ? "Each asset or set of assets in turn" : "Each asset in turn"} is assumed protected and the what-if is rerun with the same seed ({ranking.seed}, {ranking.trials} trials). Without any protection, {ranking.baseline.services_down.mean} service(s) are down per trial on average. Objective: {ranking.objective} Search: {ranking.search}.</p>
              <Table caption="Protections ranked" rows={ranking.options.map((o: any) => ({ ...o, id: o.asset_ids.join("+") }))} cols={[
                { h: "Rank", r: (o: any) => o.rank }, { h: "Assumed protected", r: (o: any) => o.name ?? o.external_id },
                { h: "Fewer services down per trial", r: (o: any) => (o.trials_changed === 0 ? "no effect in these trials" : `${o.reduction} (${o.reduction_interval[0]} to ${o.reduction_interval[1]})`) },
                { h: "Trials it changed", r: (o: any) => o.trials_changed },
                { h: "Your assumed cost", r: (o: any) => o.assumed_cost ?? "not stated" },
                { h: "Reduction per unit of cost", r: (o: any) => o.reduction_per_cost ?? "—" },
                { h: "Clearly ahead of the next?", r: (o: any) => (o.distinguishable_from_next === null ? "—" : o.distinguishable_from_next ? "yes" : "no: order not meaningful") }]} />
              <p className="muted small">{ranking.interval} Protection is assumed to work {Math.round(ranking.parameters.protection_effectiveness * 100)}% of the time{Object.keys(ranking.parameters.protection_effectiveness_by_asset ?? {}).length ? `, except on ${Object.keys(ranking.parameters.protection_effectiveness_by_asset).length} asset(s) where you stated another figure` : ""}. Costs are the numbers you entered; the platform holds no cost data.{ranking.parameters.cost_budget != null ? ` Only sets within your budget of ${ranking.parameters.cost_budget} are listed; ${ranking.over_budget} did not fit.` : ""}</p>
              {ranking.greedy && (
                <>
                  <h4>Greedy sequence</h4>
                  <p className="muted small">{ranking.greedy.method}{ranking.greedy.stopped ? ` Stopped early: ${ranking.greedy.stopped}.` : ""}</p>
                  <ol>{ranking.greedy.steps.map((g: any) => <li key={g.step}>Add {g.added_name}: {g.reduction} fewer services down per trial in total ({g.reduction_interval[0]} to {g.reduction_interval[1]}){g.distinguishable_from_runner_up === false ? `; not clearly ahead of ${g.runner_up_name}` : ""}.</li>)}</ol>
                </>
              )}
        </div>
      )}
      {cmp && (
        <div className="card" aria-live="polite" data-testid="outage-compare">
          <h4>{cmp.a.name} → {cmp.b.name}</h4>
          <div className={`banner ${cmp.paired ? "ok" : "warn"}`} role="status">{cmp.reading}</div>
          <p>Mean services down per trial: {num(cmp.services_down_mean.a, 2)} → {num(cmp.services_down_mean.b, 2)} ({cmp.services_down_mean.difference > 0 ? "+" : ""}{num(cmp.services_down_mean.difference, 2)}).</p>
          <Table caption="Difference per service" rows={cmp.services} cols={[
            { h: "Service", r: (s: any) => s.name },
            { h: "Down in A", r: (s: any) => (s.p_down_a === null ? "not in run" : pct(s.p_down_a)) },
            { h: "Down in B", r: (s: any) => (s.p_down_b === null ? "not in run" : pct(s.p_down_b)) },
            { h: "Change", r: (s: any) => (s.difference === null ? "—" : `${s.difference > 0 ? "+" : ""}${num(s.difference * 100, 1)} points`) },
            { h: "Intervals", r: (s: any) => (s.intervals_overlap === null ? "—" : s.intervals_overlap ? "overlap" : "apart") }]} />
          <p className="small muted">{cmp.disclaimer}</p>
        </div>
      )}
      <h3>Recorded runs</h3>
      <Async q={runs} empty="No simulation has been run yet.">{(d) => (
        <Table caption="Recorded simulation runs" rows={d.items} onRow={open} cols={[
          { h: "Name", r: (r: any) => r.name }, { h: "Model", r: (r: any) => <code>{r.model_version}</code> },
          { h: "Seed", r: (r: any) => r.request.seed ?? "—" }, { h: "Trials", r: (r: any) => r.request.trials ?? "—" },
          { h: "Network snapshot", r: (r: any) => (r.snapshot_sha256 ? <code title={r.snapshot_sha256}>{short(r.snapshot_sha256, 12)}</code> : "—") },
          { h: "Run", r: (r: any) => when(r.created_at) }]} />
      )}</Async>
    </>
  );
}

function BackgroundValidation({ me }: { me: Me }) {
  const q = useFetch("/semantic/validations?limit=5");
  const act = useAction();
  const ask = () => act.run(async () => {
    const r = await api("/semantic/validations", { method: "POST" });
    q.reload();
    return r.created ? "Validation queued. Refresh the list to see the result." : "A validation is already waiting; it was queued again.";
  });
  const verdict = (j: any) => j.status === "completed" ? (j.conforms ? "conforms" : `${j.result_count} violation(s)`)
    : j.status === "failed" ? `no verdict (${j.failure === "too_large" ? "too large" : "failed"})` : "no verdict yet";
  return (
    <div data-testid="background-validation">
      <h3>Background validation</h3>
      <p className="muted small">For tenants too large to validate in a request, a worker checks the whole export and stores the result.</p>
      {CAN_EXPORT.includes(me.user.role) && <p className="actions"><button onClick={ask} disabled={act.busy}>Validate in the background</button> <button onClick={q.reload}>Refresh</button></p>}
      {act.status}
      <Async q={q} empty="No background validation has been requested.">{(d) => (
        <>
          <Table caption="Background validations" rows={d.items} cols={[
            { h: "Requested", r: (j: any) => when(j.created_at) }, { h: "State", r: (j: any) => <State v={j.status} /> },
            { h: "Verdict", r: verdict }, { h: "Triples", r: (j: any) => j.triples ?? "—" },
            { h: "Content digest", r: (j: any) => (j.content_sha256 ? <code title={j.content_sha256}>{short(j.content_sha256, 12)}</code> : "—") },
            { h: "Finished", r: (j: any) => when(j.finished_at) }]} />
          <p className="muted small">{d.note}</p>
        </>
      )}</Async>
    </div>
  );
}

export function Ask({ me }: P) {
  const [out, setOut] = useState<any>(null);
  const act = useAction();
  const allowed = ["analyst", "tenant_admin"].includes(me.user.role);
  const submit = (ev: FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    const question = String(new FormData(ev.currentTarget).get("question") ?? "");
    act.run(async () => setOut(await api("/assistant/answers", { method: "POST", body: { question } })));
  };
  const label = (id: string) => { const p = out.passages.find((x: any) => x.id === id); return p ? `${p.kind} ${p.data.external_id ?? p.data.rule_id ?? p.data.vulnerability ?? short(id.split(":")[1], 8)}` : id; };
  return (
    <Page title="Ask your records" sub="Finds records that contain the words in your question and restates them, each with its source. It abstains when nothing matches.">
      <div className="banner" role="note">Matching is by words, not meaning. The answer step is a fixed template, not an AI model, and nothing leaves this platform. Your question is not stored.</div>
      {allowed ? (
        <form className="card form" onSubmit={submit}>
          <label>Question<input name="question" required maxLength={500} placeholder="Which alerts are on demo-workstation-01?" /></label>
          <button type="submit" disabled={act.busy}>Ask</button>
        </form>
      ) : <p className="state">Your role cannot ask questions here.</p>}
      {act.status}
      {out && (
        <div data-testid="ask-result">
          <h2>{out.status === "answered" ? "What the matching records say" : "No answer"}</h2>
          {out.status === "abstained" && <div className="banner warn" role="status">{out.reason}{out.problems.length > 0 && ` (${out.problems.join("; ")})`}</div>}
          {out.claims.length > 0 && (
            <ul>{out.claims.map((c: any, i: number) => <li key={i}>{c.text} <span className="muted small">Source: {c.citations.map(label).join(", ")}</span>
              {c.checked_facts?.length > 0 && <div className="muted small" data-testid={`claim-facts-${i}`}>
                Fields compared with the cited record: {c.checked_facts.map((f: any) => `${f.field} = ${f.value}`).join("; ")}</div>}
              {c.conflicting_evidence && <div className="small" data-testid={`claim-conflict-${i}`}>
                <span className="tag">conflicting evidence</span> Another retrieved record for the same item holds a different value. Neither is preferred here.</div>}
            </li>)}</ul>
          )}
          <p className="muted small">
            Words searched: {out.retrieval.terms.join(", ") || "none"}.
            {out.retrieval.terms_not_searched > 0 && ` ${out.retrieval.terms_not_searched} further word(s) of the question were not searched: ask a shorter question to include them.`}
            {out.retrieval.unmatched_terms.length > 0 && ` Found in no record used: ${out.retrieval.unmatched_terms.join(", ")}.`}
            {` ${out.retrieval.matching_records} matching record(s), ${out.retrieval.passages_used} used.`}
            {out.retrieval.candidates_limited.length > 0 && ` Only the newest 50 were read for: ${out.retrieval.candidates_limited.join(", ")}.`}
          </p>
          {(out.uncertainties ?? []).map((u: string, i: number) => <p key={i} className="muted small">{u}</p>)}
          <p className="muted small">{out.note}</p>
        </div>
      )}
    </Page>
  );
}
