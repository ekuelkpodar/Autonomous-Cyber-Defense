import { useState } from "react";
import type { Me } from "./App";
import { download } from "./api";
import { Async, ErrorBox, KV, Page, State, Table, short, useFetch, useSession, when } from "./ui";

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
                  {m.meaning} Computed by {m.algorithm} ({m.library}), {m.directed ? "using direction" : "ignoring direction"}, unweighted, exact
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
