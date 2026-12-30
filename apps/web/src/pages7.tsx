import type React from "react";
import { useEffect, useState } from "react";
import type { Me } from "./App";
import { api, download } from "./api";
import { Async, KV, Label, Page, State, Table, short, useAction, useFetch, useSession, when } from "./ui";

type P = { me: Me; arg?: string };
const VIEWS: [string, string, string][] = [
  ["command", "Command center", "What waits for a person, with counts of stored records and where each list is."],
  ["inventory", "AI inventory", "Declared agents and tools: owner, model, status and approval."],
  ["activity", "Agent activity", "Reported runs with their timeline, drawn on a time axis and as a list. Cost and token use are not recorded."],
  ["identity", "Identity explorer", "What each delegation grants, how that changed, and which granted items were requested here. A request is not use."],
  ["intel", "Threat references", "Published framework identifiers to browse, and the proposed links from local AI rules. No threat feed is loaded."],
  ["queue", "AI security queue", "Decisions with their reason codes, and the shadow rules evaluated on stored records."],
  ["graph", "Temporal graph", "The declared inventory now or as a kept snapshot held it. Every edge is declared, none is observed."],
  ["cloud", "Cloud and collectors", "Cloud identifiers from listings you import, with their age, and which collectors report. An inventory, not coverage."],
  ["incident", "Incident workspace", "Requests that raised an alert, with related records and counter-evidence."],
  ["twin", "Digital twin", "What-if on the declared inventory: before and after, with the assumptions and unknowns."],
  ["response", "Response review", "Held requests that wait for a second person, and local containment of an agent. An approval runs nothing by itself."],
  ["governance", "Governance", "Documents, memory and components; specialists; sector profiles; risk coverage; exports of AI records."],
];
const KIND: Record<string, string> = { reported: "Reported", observed: "Observed", decided: "Decided here", local_effect: "Demo tool", reviewed: "Reviewed" };
const refs = (d: any) => [d.action, d.tool_ref && `tool ${d.tool_ref}`, d.resource_ref && `record ${d.resource_ref}`, d.destination_ref && `to ${d.destination_ref}`].filter(Boolean).join(" · ");

/** Arrow keys, Home and End move between the tabs of one tab list and activate the tab they land on. */
const tabKeys = (e: React.KeyboardEvent<HTMLDivElement>) => {
  const step = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : e.key === "Home" ? "first" : e.key === "End" ? "last" : null;
  if (step === null) return;
  const tabs = Array.from(e.currentTarget.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
  const at = tabs.indexOf(document.activeElement as HTMLButtonElement);
  if (at < 0) return;
  e.preventDefault();
  const next = step === "first" ? 0 : step === "last" ? tabs.length - 1 : (at + step + tabs.length) % tabs.length;
  sessionStorage.setItem("acip.ai.focus", tabs[next].textContent ?? "");
  tabs[next].focus(); tabs[next].click();
};

/** A second row of tabs inside one view. The choice is kept for the browser session. */
function Sub({ id, items, children }: { id: string; items: [string, string][]; children: (k: string) => any }) {
  const [k, setK] = useSession(`ai.sub.${id}`, items[0][0]);
  const cur = items.some(([x]) => x === k) ? k : items[0][0];
  return (
    <>
      <div className="filters" role="tablist" aria-label="Sections of this view" onKeyDown={tabKeys}>
        {items.map(([x, label]) => <button key={x} role="tab" aria-selected={cur === x} tabIndex={cur === x ? 0 : -1} className={cur === x ? "primary" : ""} onClick={() => setK(x)}>{label}</button>)}
      </div>
      {children(cur)}
    </>
  );
}

/** AI activity: what agents were reported to do, what this service decided about each proposed action, and what is not known. */
export function AiActivity({ me, arg }: P) {
  const mode = useFetch("/ai/mode");
  const view = VIEWS.find(([k]) => k === arg) ?? VIEWS[0];
  const tab = view[0];
  // Changing the view changes the address, which mounts the page again: put the focus back on the tab that was chosen by key.
  const refocus = (el: HTMLButtonElement | null) => {
    if (el && sessionStorage.getItem("acip.ai.focus") === el.textContent) { sessionStorage.removeItem("acip.ai.focus"); el.focus(); }
  };
  return (
    <Page title="AI activity" sub="What AI agents asked to do, what this service decided about each request, and what the records do not show.">
      <Async q={mode}>{(m) => (
        <div className="banner" role="note" data-testid="ai-mode">
          <strong>Mode: {m.mode}.</strong> {m.meaning} Policy <code>{m.policy_version}</code>. <span className="muted">{m.coverage_note}</span>
        </div>
      )}</Async>
      <div className="filters" role="tablist" aria-label="AI activity views" onKeyDown={tabKeys}>
        {VIEWS.map(([k, label]) => <button key={k} role="tab" aria-selected={tab === k} tabIndex={tab === k ? 0 : -1} ref={tab === k ? refocus : undefined} className={tab === k ? "primary" : ""} onClick={() => { window.location.hash = `#/ai/${k}`; }}>{label}</button>)}
      </div>
      <p className="muted" data-testid="ai-view-note">{view[2]}</p>
      {tab === "command" && <CommandCenter />}
      {tab === "inventory" && <Inventory />}
      {tab === "activity" && <Runs />}
      {tab === "identity" && <Sub id="identity" items={[["granted", "Granted"], ["counts", "Usual ranges"]]}>{(k) => k === "granted" ? <Identity /> : <Baselines />}</Sub>}
      {tab === "intel" && <Reference me={me} part="intel" />}
      {tab === "queue" && <Sub id="queue" items={[["decisions", "Decisions"], ["rules", "Rules (shadow)"]]}>{(k) => k === "decisions" ? <Decisions /> : <Rules />}</Sub>}
      {tab === "graph" && <><AsOf /><WhatIf me={me} part="graph" /></>}
      {tab === "cloud" && <Sub id="cloud" items={[["coverage", "Listings"], ["contracts", "Integration contracts"]]}>{(k) => k === "coverage" ? <Cloud me={me} /> : <Reference me={me} part="contracts" />}</Sub>}
      {tab === "incident" && <Incident />}
      {tab === "twin" && <WhatIf me={me} part="twin" />}
      {tab === "response" && <><Sub id="response" items={[["reviews", "Held requests"], ["containment", "Containment"]]}>{(k) => k === "reviews" ? <Reviews me={me} /> : <Containment me={me} />}</Sub><p className="muted small">Response plans for incidents, their policy checks, simulation and second-person review are under <a href="#/plans">Plans and approval</a>.</p></>}
      {tab === "governance" && <Sub id="governance" items={[["data", "Documents, memory, components"], ["specialists", "Specialists"], ["sectors", "Sector profiles"], ["coverage", "Risk coverage"], ["exports", "Exports"]]}>{(k) => k === "data" ? <DataSecurity /> : k === "coverage" ? <DomainCoverage me={me} /> : k === "exports" ? <AiExports me={me} /> : <Reference me={me} part={k} />}</Sub>}
    </Page>
  );
}

const go = (view: string) => `#/ai/${view}`;
// A decision is worded by the mode it was made in: SHADOW only says what would have been decided.
const decisionWord = (mode: string, outcome: string) => {
  const o = ({ ALLOW: ["would allow", "allowed locally"], DENY: ["would deny", "denied locally"], REQUIRE_REVIEW: ["would require review", "held for review locally"] } as Record<string, string[]>)[outcome];
  return !o ? outcome : mode === "SHADOW" ? o[0] : mode === "LOCAL_ENFORCE" ? o[1] : outcome;
};

/** Counts of stored rows with their denominators. Each links to the view that lists the rows. */
function CommandCenter() {
  const q = useFetch("/ai/overview");
  return (
    <Async q={q}>{(d) => (
      <div data-testid="ai-command">
        <section className="card">
          <h3>Needs a person</h3>
          {d.needs_attention.length === 0 ? <p className="state">Nothing is waiting in the stored records. That says nothing about activity no collector reported.</p> : (
            <ul data-testid="ai-attention">{d.needs_attention.map((a: any, i: number) => (
              <li key={i}><a href={go(a.view)}>{a.count === null ? a.what : `${a.what[0].toUpperCase()}${a.what.slice(1)}: ${a.count}`}</a> <span className="muted small">{a.why}</span></li>
            ))}</ul>
          )}
        </section>
        <KV items={[
          ["Agents usable now", <a href={go(d.counts.agents.view)}>{d.counts.agents.usable} of {d.counts.agents.of}</a>],
          ["Agents that never reported an event", `${d.counts.agents.never_reported} of ${d.counts.agents.of}`],
          ["Agent records labelled synthetic", `${d.counts.agents.synthetic} of ${d.counts.agents.of}`],
          ["Delegations in force", <a href={go(d.counts.delegations.view)}>{d.counts.delegations.in_force} of {d.counts.delegations.of} ({d.counts.delegations.revoked} revoked, {d.counts.delegations.expired} expired)</a>],
          [`Decisions in the last ${d.counts.decisions.window_days} days`, <a href={go(d.counts.decisions.view)}>{d.counts.decisions.counted}{d.counts.decisions.cap_reached ? " or more" : ""}{d.counts.decisions.by_outcome.length ? ": " + d.counts.decisions.by_outcome.map((o: any) => `${o.count} ${o.wording}`).join(", ") : ""}</a>],
          ["Held requests waiting for review", <a href={go(d.counts.reviews.view)}>{d.counts.reviews.pending} of {d.counts.reviews.of} ({d.counts.reviews.expired_unanswered} expired unanswered)</a>],
          ["Collectors reporting", <a href={go(d.counts.collectors.view)}>{d.counts.collectors.reporting} of {d.counts.collectors.of}</a>],
        ]} />
        <p className="muted small">{d.note} As of {when(d.as_of)}.</p>
        <h4>Not shown</h4>
        <ul className="small muted">{d.not_shown.map((x: string, i: number) => <li key={i}>{x}</li>)}</ul>
      </div>
    )}</Async>
  );
}

const G_CHANGE: Record<string, string> = { recorded: "First recorded", changed: "Limits changed", revoked: "Revoked" };
const show = (v: any) => Array.isArray(v) ? (v.join(", ") || "none") : v === null ? "not set" : String(v);

/** Delegations as granted, and how each grant's limits changed. Granted is not used: use is under Usual ranges and Agent activity. */
function Identity() {
  const grants = useFetch("/ai/delegations?limit=50");
  const [sel, setSel] = useState<string | null>(null);
  return (
    <>
      <p className="muted small">A delegation says what an agent may ask for. It is not a record that the agent did so. Select one to see how its limits changed.</p>
      <Async q={grants} empty="No delegation is on record.">{(d) => (
        <Table caption="Delegations" rows={d.items} selected={sel} onRow={(r: any) => setSel(r.id)} cols={[
          { h: "Grant", r: (r: any) => <code>{r.external_id}</code> },
          { h: "Agent", r: (r: any) => r.agent_ref },
          { h: "From", r: (r: any) => r.delegator_ref },
          { h: "Task", r: (r: any) => r.task_ref },
          { h: "Allows", r: (r: any) => r.allowed_actions.join(", ") },
          { h: "Up to", r: (r: any) => r.classification_ceiling },
          { h: "Calls", r: (r: any) => r.budget_calls === null ? "No limit set" : `${r.calls_used} of ${r.budget_calls}` },
          { h: "State", r: (r: any) => <State v={r.revoked ? "revoked" : r.expired ? "expired" : r.starts_at && new Date(r.starts_at) > new Date() ? "not started" : "active"} /> },
        ]} />
      )}</Async>
      {sel && <GrantHistory id={sel} key={sel} />}
      {sel && <GrantRequests id={sel} key={`req-${sel}`} />}
    </>
  );
}

const G_STATE: Record<string, string> = { requested_and_allowed: "Requested, allowed at least once", requested_never_allowed: "Requested, never allowed",
  not_requested_here: "Not requested here" };
const G_DIM: [string, string][] = [["action", "Action"], ["tool", "Tool"], ["resource", "Record"], ["destination", "Destination"]];

/** What the grant lists next to the decision records made under it. Counts of requests, never a claim of use. */
function GrantRequests({ id }: { id: string }) {
  const q = useFetch(`/ai/delegations/${id}/requests`);
  return (
    <Async q={q}>{(d) => {
      const granted = G_DIM.flatMap(([k, label]) => d[k].granted.map((x: any) => ({ ...x, id: `${k}:${x.value}`, dim: label })));
      const outside = G_DIM.flatMap(([k, label]) => d[k].requested_outside_grant.map((x: any) => ({ ...x, id: `${k}:${x.value}`, dim: label })));
      return (
        <section className="card" data-testid="grant-requests">
          <h3>Granted, next to what was requested here</h3>
          <p className="muted small">{d.note}</p>
          <p className="small">Requests under this delegation: {d.requests_under_this_delegation}, among the {d.decisions_examined} decisions examined.
            {d.capped ? " The count is partial." : ""}</p>
          {granted.length === 0 ? <p className="muted">This delegation lists nothing.</p> : <Table caption="Granted items and the requests that named them" rows={granted} cols={[
            { h: "Kind", r: (r: any) => r.dim }, { h: "Granted", r: (r: any) => <code>{r.value}</code> },
            { h: "Requests", r: (r: any) => r.requests }, { h: "Allowed", r: (r: any) => r.allowed }, { h: "Denied", r: (r: any) => r.denied }, { h: "Held", r: (r: any) => r.held }, { h: "No decision", r: (r: any) => r.no_decision },
            { h: "Last request", r: (r: any) => r.last_request_at ? when(r.last_request_at) : "—" },
            { h: "Reading", r: (r: any) => <span data-testid={`grant-item-${r.value}`}>{G_STATE[r.state] ?? r.state}</span> },
          ]} />}
          <h3>Requested under this delegation but not in it</h3>
          {outside.length === 0 ? <p className="muted">{d.complete === true ? "No request under this delegation named anything outside it." : "None among the decisions examined; not all were read."}</p> : <Table caption="Requests that named something the delegation does not list" rows={outside} cols={[
            { h: "Kind", r: (r: any) => r.dim }, { h: "Requested", r: (r: any) => <code>{r.value}</code> },
            { h: "Requests", r: (r: any) => r.requests }, { h: "Allowed", r: (r: any) => r.allowed }, { h: "Denied", r: (r: any) => r.denied }, { h: "Held", r: (r: any) => r.held }, { h: "No decision", r: (r: any) => r.no_decision },
            { h: "Last request", r: (r: any) => when(r.last_request_at) },
          ]} />}
        </section>
      );
    }}</Async>
  );
}

/** The run's records drawn on one time axis: one row per request, one mark per record. The list below is the same data as text. */
function Strip({ timeline }: { timeline: any[] }) {
  const rowsOf = new Map<string, { label: string; marks: { at: number; decided: boolean }[] }>();
  timeline.forEach((t, i) => {
    const at = new Date(t.at).getTime();
    if (Number.isNaN(at)) return;
    const key = t.request_id ?? `#${i}`;
    const row = rowsOf.get(key) ?? { label: t.request_id ?? t.what, marks: [] as { at: number; decided: boolean }[] };
    row.marks.push({ at, decided: t.kind === "decided" || t.kind === "local_effect" || t.kind === "reviewed" });
    rowsOf.set(key, row);
  });
  const items = Array.from(rowsOf.values());
  const all = items.flatMap((r) => r.marks.map((m) => m.at));
  if (all.length < 2) return null;
  const start = Math.min(...all), span = Math.max(...all) - start;
  if (span <= 0) return <p className="muted small">Every record of this run carries the same time, so there is nothing to draw.</p>;
  const secs = (ms: number) => `${(ms / 1000).toFixed(ms < 10000 ? 1 : 0)} s`;
  const pos = (at: number) => `${((at - start) / span) * 100}%`;
  return (
    <figure className="strip" data-testid="ai-run-strip">
      <figcaption className="muted small">One row per request, one mark per record, placed by the time each record carries ({secs(span)} from first to last). A square mark is this service's own record (a decision, the demo tool, a review); a round mark was reported by a collector, and its time is as reported. The line only joins records of one request: it is not a measured duration of anything.</figcaption>
      <div role="img" aria-label={`Time strip: ${all.length} records in ${items.length} rows over ${secs(span)}. The timeline list below has the same records as text.`}>
        {items.map((r, i) => {
          const from = Math.min(...r.marks.map((m) => m.at)), to = Math.max(...r.marks.map((m) => m.at));
          return (
            <div className="striprow" key={i}>
              <span className="striplabel small">{r.label}</span>
              <span className="striptrack">
                {to > from && <span className="stripline" style={{ left: pos(from), width: `${((to - from) / span) * 100}%` }} />}
                {r.marks.map((m, j) => <span key={j} className={`stripmark${m.decided ? " decided" : ""}`} style={{ left: pos(m.at) }} />)}
              </span>
              <span className="small muted">{r.marks.length} {r.marks.length === 1 ? "record" : "records"}, first at +{secs(from - start)}{r.marks.some((m) => m.decided) ? " · recorded here" : ""}</span>
            </div>
          );
        })}
      </div>
    </figure>
  );
}

function GrantHistory({ id }: { id: string }) {
  const q = useFetch(`/ai/delegations/${id}/history`);
  return (
    <Async q={q}>{(d) => (
      <section className="card" data-testid="grant-history">
        <h3>History of <code>{d.external_id}</code></h3>
        <p className="muted small">{d.note}</p>
        <Table caption="Recorded changes to this delegation" rows={d.revisions} cols={[
          { h: "Recorded", r: (r: any) => when(r.effective_from) },
          { h: "Change", r: (r: any) => G_CHANGE[r.change] ?? r.change },
          { h: "What changed", r: (r: any) => r.changed_fields.length ? r.changed_fields.map((f: string) => `${f.replace(/_/g, " ")}: ${show(r.state[f])}`).join("; ") : "—" },
          { h: "Tools allowed then", r: (r: any) => show(r.state.allowed_tools) },
          { h: "Up to", r: (r: any) => show(r.state.classification_ceiling) },
        ]} />
      </section>
    )}</Async>
  );
}

/** As-of selector for the temporal view. Shows what was kept; nothing is reconstructed. */
const DRAW_LIMIT = 120;
type GNode = { id: string; kind: string; label: string; sub: string[]; off: boolean; x: number; y: number };

/** The declared inventory drawn in three columns. Every line is a declared relationship; the tables below hold the same records. */
function InventoryDrawing({ c }: { c: any }) {
  const [pick, setPick] = useState<string | null>(null);
  const cut = (t: string, n = 26) => (t.length > n ? `${t.slice(0, n - 1)}…` : t);
  const W = 250, H = 52, GAP = 12, COLX = [10, 330, 650], HEAD = 22;
  const total = c.identities.length + c.agents.length + c.delegations.length + c.tools.length + c.destinations.length;
  if (total === 0) return <p className="state" data-testid="inv-drawing-none">Nothing is declared, so there is nothing to draw.</p>;
  if (total > DRAW_LIMIT) return <p className="state" data-testid="inv-drawing-none">Not drawn: {total} records are more than the {DRAW_LIMIT} a drawing can show legibly. The tables below list them.</p>;
  const nodes: GNode[] = [];
  const heads: { x: number; y: number; t: string }[] = [];
  const place = (col: number, groups: [string, any[], (r: any) => Omit<GNode, "x" | "y">][]) => {
    let y = 0;
    for (const [title, list, make] of groups) {
      heads.push({ x: COLX[col], y: y + 14, t: `${title} (${list.length})` });
      y += HEAD;
      for (const r of list) { nodes.push({ ...make(r), x: COLX[col], y }); y += H + GAP; }
      y += 10;
    }
    return y;
  };
  const h1 = place(0, [
    ["Identities", c.identities, (r) => ({ id: `i:${r.ref}`, kind: "Identity", label: r.ref, sub: [r.status], off: r.status !== "active" })],
    ["Agents", c.agents, (r) => ({ id: `a:${r.ref}`, kind: "Agent", label: r.ref, sub: [`${r.status}, ${r.approval_state}`, `runs on ${r.asset_ref}${r.identity_ref ? `; acts as ${r.identity_ref}` : ""}`], off: r.status !== "active" || r.approval_state !== "approved" })],
  ]);
  const h2 = place(1, [["Delegations", c.delegations, (r) => ({ id: `d:${r.ref}`, kind: "Delegation", label: r.ref, sub: [`task ${r.task_ref}`, `${r.revoked ? "revoked" : "not revoked"}${r.expires_at ? `, ends ${when(r.expires_at)}` : ""}`], off: !!r.revoked })]]);
  const h3 = place(2, [
    ["Tools", c.tools, (r) => ({ id: `t:${r.ref}`, kind: "Tool", label: r.ref, sub: [r.approved ? "a version is approved" : "no approved version"], off: !r.approved })],
    ["Destinations", c.destinations, (r) => ({ id: `x:${r.ref}`, kind: "Destination", label: r.ref, sub: [`${r.status}, up to ${r.max_classification}`], off: r.status !== "approved" })],
  ]);
  const at = Object.fromEntries(nodes.map((n) => [n.id, n]));
  const edges: { a: string; b: string; say: string }[] = [];
  const add = (a: string, b: string, say: string) => { if (at[a] && at[b]) edges.push({ a, b, say }); };
  for (const d of c.delegations) {
    add(`i:${d.delegator_identity_ref}`, `d:${d.ref}`, `${d.ref} delegated by ${d.delegator_identity_ref}`);
    add(`a:${d.agent_ref}`, `d:${d.ref}`, `${d.ref} delegates to ${d.agent_ref}`);
    for (const t of d.allowed_tools ?? []) add(`d:${d.ref}`, `t:${t}`, `${d.ref} permits tool ${t}`);
    for (const x of d.destination_refs ?? []) add(`d:${d.ref}`, `x:${x}`, `${d.ref} permits destination ${x}`);
  }
  const near = (id: string) => pick === id || edges.some((e) => (e.a === pick && e.b === id) || (e.b === pick && e.a === id));
  const height = Math.max(h1, h2, h3);
  const chosen = pick ? at[pick] : null;
  return (
    <div data-testid="inv-drawing">
      <div className="tablewrap drawing" role="region" aria-label="Drawing of the declared inventory" tabIndex={0}>
        <svg width={910} height={height} viewBox={`0 0 910 ${height}`} role="group" aria-label={`Declared inventory: ${nodes.length} records and ${edges.length} declared relationships`}>
          {heads.map((h) => <text key={h.t + h.x} x={h.x} y={h.y} className="dhead">{h.t}</text>)}
          {edges.map((e, i) => {
            const a = at[e.a], b = at[e.b];
            const x1 = a.x + W, y1 = a.y + H / 2, x2 = b.x, y2 = b.y + H / 2, m = (x1 + x2) / 2;
            return <path key={i} d={`M${x1},${y1} C${m},${y1} ${m},${y2} ${x2},${y2}`} className={`dedge${pick ? (e.a === pick || e.b === pick ? " on" : " dim") : ""}`}><title>{`${e.say} (declared)`}</title></path>;
          })}
          {nodes.map((n) => (
            <g key={n.id} role="button" tabIndex={0} aria-pressed={pick === n.id}
              className={`dnode${n.off ? " off" : ""}${pick ? (near(n.id) ? " on" : " dim") : ""}`}
              onClick={() => setPick(pick === n.id ? null : n.id)}
              onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); setPick(pick === n.id ? null : n.id); } }}>
              <rect x={n.x} y={n.y} width={W} height={H} rx={n.kind === "Delegation" ? 20 : 4} />
              <text x={n.x + 10} y={n.y + 17} className="dlabel">{cut(n.label, 26)}</text>
              <text x={n.x + W - 8} y={n.y + 17} textAnchor="end" className="dsub">{n.kind.toLowerCase()}</text>
              <text x={n.x + 10} y={n.y + 31} className="dsub">{cut(n.sub[0], 44)}</text>
              {n.sub[1] && <text x={n.x + 10} y={n.y + 44} className="dsub">{cut(n.sub[1], 44)}</text>}
            </g>
          ))}
        </svg>
      </div>
      <p className="muted small" aria-live="polite">
        {chosen ? <>Selected {chosen.kind.toLowerCase()} <code>{chosen.label}</code>: {edges.filter((e) => e.a === pick || e.b === pick).map((e) => e.say).join("; ") || "no declared relationship drawn"}. Select it again to clear.</>
          : <>Select a box to see only its declared relationships.</>}
        {" "}A line is a declared relationship, not a connection and not use. A dashed box is a record whose state is written in it (revoked, not approved, not active); "runs on" and "acts as" are written in the agent's box instead of drawn.
      </p>
    </div>
  );
}

function AsOf() {
  const [at, setAt] = useState("");
  const iso = at ? new Date(at).toISOString() : null;
  const q = useFetch(iso ? `/ai/dependencies?as_of=${encodeURIComponent(iso)}` : "/ai/dependencies", [iso]);
  return (
    <section className="card">
      <h3>Declared inventory {iso ? "as of a past time" : "now"}</h3>
      <div className="row">
        <label>As of <input type="datetime-local" data-testid="asof-input" value={at} onChange={(e) => setAt(e.target.value)} /></label>
        {at && <button onClick={() => setAt("")}>Back to now</button>}
      </div>
      <p className="muted small">Legend: every relationship here, drawn or listed, is <strong>declared</strong> by an inventory import (runs on, acts as, delegates to, delegated by, narrows, permits tool, permits destination). None is observed, and none says that a connection exists.</p>
      <Async q={q}>{(d) => (
        <div data-testid="asof-result">
          {d.available === false ? <p className="state">Not available for that time: {d.reason}</p> : (
            <>
              <p className="small">{d.snapshot ? <>Kept snapshot “{d.snapshot.label}” taken {when(d.snapshot.taken_at)}. </> : null}{d.note}</p>
              {d.content && <InventoryDrawing c={d.content} />}
              <Table caption="Declared delegations" rows={d.content?.delegations ?? []} cols={[
                { h: "Delegation", r: (r: any) => <code>{r.ref}</code> }, { h: "Agent", r: (r: any) => r.agent_ref },
                { h: "Task", r: (r: any) => r.task_ref }, { h: "Tools", r: (r: any) => show(r.allowed_tools) },
                { h: "Destinations", r: (r: any) => show(r.destination_refs) }, { h: "State", r: (r: any) => r.revoked ? "revoked" : "not revoked" },
              ]} />
            </>
          )}
          {d.delegations_as_recorded_then && (
            <>
              <h4>Delegations as recorded at that time</h4>
              <p className="muted small">{d.history_note}</p>
              {d.delegations_as_recorded_then.length === 0 ? <p className="state">No delegation had been recorded by then.</p> : (
                <Table caption="Delegations as recorded then" rows={d.delegations_as_recorded_then} cols={[
                  { h: "Delegation", r: (r: any) => <code>{r.external_id}</code> }, { h: "Agent", r: (r: any) => r.state.agent },
                  { h: "Tools", r: (r: any) => show(r.state.allowed_tools) }, { h: "Up to", r: (r: any) => show(r.state.classification_ceiling) },
                  { h: "State", r: (r: any) => r.state.revoked ? "revoked" : "not revoked" }, { h: "Recorded", r: (r: any) => when(r.effective_from) },
                ]} />
              )}
            </>
          )}
          <p className="muted small">{d.graph_projection.note} Waiting projection messages: {d.graph_projection.pending_messages}.</p>
        </div>
      )}</Async>
    </section>
  );
}

const CLOUD_FORMATS: [string, string][] = [["aws-tagging", "AWS: Resource Groups Tagging API get-resources output (JSON)"],
  ["azure-resources", "Azure: list of resources with id, type and location (JSON)"], ["gcp-assets", "Google Cloud: Asset Inventory assets, one per line (NDJSON)"]];

/** Identifiers read from cloud listings an operator supplies. An inventory with its age, not coverage; nothing is fetched. */
function Cloud({ me }: { me: Me }) {
  const q = useFetch("/ai/cloud");
  const act = useAction();
  const can = me.user.role === "analyst" || me.user.role === "tenant_admin";
  const [fmt, setFmt] = useState("aws-tagging");
  const [taken, setTaken] = useState("");
  const [ownerTag, setOwnerTag] = useState("");
  const [label, setLabel] = useState("imported");
  const [sel, setSel] = useState<any>(null);
  const upload = (file: File | undefined) => file && act.run(async () => {
    if (!taken) throw { code: "missing", message: "Say when the export was taken before choosing the file." };
    const text = await file.text();
    let document: any = text;
    if (fmt !== "gcp-assets") { try { document = JSON.parse(text); } catch { throw { code: "not_json", message: "The file is not JSON." }; } }
    const out = await api("/ai/cloud/exports", { method: "POST", body: { format: fmt, data_label: label, exported_at: new Date(taken).toISOString(), document, ...(ownerTag.trim() ? { owner_tag: ownerTag.trim() } : {}) } });
    q.reload();
    return `Recorded ${out.recorded} of ${out.entries} entries (${out.rejected_count} rejected, ${out.skipped_repeats} repeated). ${out.gap}`;
  });
  return (
    <>
      <Async q={q}>{(d) => (
        <>
          {d.accounts.length === 0
            ? <div className="banner warn" role="note" data-testid="cloud-none">No cloud listing has been imported: account boundaries, cloud ownership and cloud resources are unknown here. Nothing is fetched from a cloud account; a listing is a file you supply.</div>
            : <>
              <div className="banner warn" role="note" data-testid="cloud-note">{d.note}</div>
              {!d.totals.complete && <div className="banner warn" role="note">More than {d.accounts_limit} accounts are on record. The list and the counts below cover the first {d.accounts_limit} by provider and account, not all of them.</div>}
              <KV items={[["Accounts in imported listings", d.totals.complete ? d.totals.accounts : `${d.totals.accounts} or more`], ["Resource identifiers on record", d.totals.resources],
                ["With no owner stated", `${d.totals.without_owner} of ${d.totals.resources}`],
                ["Type name on the maintainers' AI list", `${d.totals.type_on_ai_list} of ${d.totals.resources}`],
                ["Not in the newest export of their account", `${d.totals.not_in_newest_export} of ${d.totals.resources}`]]} />
              <p className="muted small">{d.ai_type_rule.note}</p>
              <Table caption="Accounts in imported cloud listings" rows={d.accounts.map((a: any) => ({ ...a, id: `${a.provider}|${a.account_ref}` }))} selected={sel?.id} onRow={(a: any) => setSel(a)} cols={[
                { h: "Provider", r: (a: any) => a.provider.toUpperCase() },
                { h: "Account", r: (a: any) => a.account_ref ? <code>{a.account_ref}</code> : "Not named in the identifier" },
                { h: "Identifiers", r: (a: any) => a.resources },
                { h: "No owner stated", r: (a: any) => a.without_owner },
                { h: "Type on AI list", r: (a: any) => a.type_on_ai_list },
                { h: "Not in newest export", r: (a: any) => a.not_in_newest_export },
                { h: "Newest export, as stated", r: (a: any) => <span data-testid={`cloud-age-${a.provider}`}>{when(a.newest_export_at)} ({a.newest_export_age_days} {a.newest_export_age_days === 1 ? "day" : "days"} ago)</span> },
                { h: "Data", r: (a: any) => <Label v={a.data_label} /> },
                { h: "What the listing leaves out", r: (a: any) => <span className="small">{a.gap}</span>, w: "26%" },
              ]} />
              {sel && <CloudResources key={sel.id} provider={sel.provider} account={sel.account_ref} can={can} />}
              <h3>Imported files</h3>
              <Table caption="Imported cloud listings" rows={d.imports} cols={[
                { h: "Imported", r: (i: any) => when(i.imported_at) }, { h: "Format", r: (i: any) => i.format },
                { h: "Export taken, as stated", r: (i: any) => when(i.exported_at) },
                { h: "Recorded", r: (i: any) => i.recorded }, { h: "Rejected", r: (i: any) => i.rejected }, { h: "Repeats", r: (i: any) => i.skipped },
                { h: "Owner tag", r: (i: any) => i.owner_tag ?? "None named" },
                { h: "File digest", r: (i: any) => <code>{short(i.file_sha256, 12)}</code> },
              ]} />
            </>}
        </>
      )}</Async>
      {can ? <section className="card" data-testid="cloud-import">
        <h3>Import a cloud listing</h3>
        <p className="muted small">Run the listing yourself and choose the file. Only the identifier, account, type, region and the value of the one owner tag you name are kept; the file is not stored. Say when the export was taken first.</p>
        <div className="filters">
          <label>Format<select value={fmt} onChange={(e) => setFmt(e.target.value)}>{CLOUD_FORMATS.map(([k, t]) => <option key={k} value={k}>{t}</option>)}</select></label>
          <label>Export taken at<input type="datetime-local" value={taken} onChange={(e) => setTaken(e.target.value)} /></label>
          <label>Owner tag name (optional)<input value={ownerTag} onChange={(e) => setOwnerTag(e.target.value)} maxLength={128} /></label>
          <label>Data<select value={label} onChange={(e) => setLabel(e.target.value)}><option value="imported">imported</option><option value="synthetic">synthetic</option></select></label>
          <label>Listing file<input type="file" accept=".json,.ndjson,.jsonl,application/json" disabled={act.busy} onChange={(e) => { upload(e.target.files?.[0]); e.target.value = ""; }} /></label>
        </div>
        {act.status}
      </section> : <p className="muted small">Importing a listing needs the analyst role.</p>}
      <h3>Collectors</h3>
      <Coverage />
      <MachineCredentials admin={me.user.role === "tenant_admin"} />
    </>
  );
}

const RELATIONS: Record<string, string> = { runs_on: "is said to run on", uses: "is said to use" };

function CloudLinks({ provider, account, resources, can }: { provider: string; account: string; resources: any[]; can: boolean }) {
  const q = useFetch("/ai/cloud/links");
  const agents = useFetch("/ai/assets?limit=100");
  const act = useAction();
  const [res, setRes] = useState("");
  const [agent, setAgent] = useState("");
  const [rel, setRel] = useState("runs_on");
  const declare = () => act.run(async () => {
    if (!res || !agent) throw { code: "missing", message: "Choose an identifier and an agent first." };
    await api("/ai/cloud/links", { method: "POST", body: { resource_id: res, agent_id: agent, relation: rel } });
    q.reload();
    return "Recorded as your statement. Nothing was checked against the cloud account.";
  });
  const withdraw = (id: string) => act.run(async () => { await api(`/ai/cloud/links/${id}/withdraw`, { method: "POST", body: {} }); q.reload(); return "Link withdrawn. The record of who declared it is kept."; });
  return (
    <div data-testid="cloud-links">
      <h3>Agents a person linked to these identifiers</h3>
      <Async q={q}>{(d) => {
        const mine = d.items.filter((l: any) => l.provider === provider && l.account_ref === account);
        return (
          <>
            <p className="muted small">{d.note}</p>
            {mine.length === 0 ? <p className="muted">No link has been declared for this account.{d.items.length >= d.limit ? ` Only the newest ${d.limit} links are read.` : ""}</p>
              : <Table caption="Declared links between agents and the selected account's identifiers" rows={mine} cols={[
                { h: "Agent", r: (l: any) => <>{l.agent_name}<div className="small"><code>{l.agent_external_id}</code>, {l.agent_status}</div></> },
                { h: "Statement", r: (l: any) => RELATIONS[l.relation] ?? l.relation },
                { h: "Identifier", r: (l: any) => <><code>{l.resource_identifier}</code>{l.graph_label && <div className="small">In the graph as: {l.graph_label}</div>}{l.resource_not_in_newest_export && <div className="small">Not in the newest export of this account</div>}</>, w: "34%" },
                { h: "Declared", r: (l: any) => when(l.declared_at) },
                { h: "State", r: (l: any) => l.state === "withdrawn" ? `Withdrawn ${when(l.withdrawn_at)}` : "Standing (declared, not observed)" },
                { h: "Data", r: (l: any) => <Label v={l.data_label} /> },
                ...(can ? [{ h: "Action", r: (l: any) => l.state === "standing" ? <button disabled={act.busy} onClick={() => withdraw(l.id)}>Withdraw</button> : "None" }] : []),
              ]} />}
          </>
        );
      }}</Async>
      {can && <div className="filters">
        <label>Identifier to link<select value={res} onChange={(e) => setRes(e.target.value)}><option value="">Choose</option>{resources.map((r: any) => <option key={r.id} value={r.id}>{r.resource_type}: {short(r.resource_id, 60)}</option>)}</select></label>
        <label>Registered agent<select value={agent} onChange={(e) => setAgent(e.target.value)}><option value="">Choose</option>{(agents.data?.items ?? []).map((a: any) => <option key={a.id} value={a.id}>{a.name} ({a.external_id})</option>)}</select></label>
        <label>Your statement<select value={rel} onChange={(e) => setRel(e.target.value)}><option value="runs_on">The agent runs on it</option><option value="uses">The agent uses it</option></select></label>
        <button disabled={act.busy} onClick={declare}>Record link</button>
      </div>}
      {act.status}
    </div>
  );
}

function CloudResources({ provider, account, can }: { provider: string; account: string; can: boolean }) {
  const q = useFetch(`/ai/cloud/resources?limit=100&provider=${encodeURIComponent(provider)}&account=${encodeURIComponent(account)}`);
  return (
    <Async paged q={q} empty="No identifier is on record for this account.">{(d) => (
      <section className="card" data-testid="cloud-resources">
        <h3>Identifiers in {provider.toUpperCase()} {account || "(account not named)"}</h3>
        <Table caption="Cloud resource identifiers of the selected account" rows={d.items} cols={[
          { h: "Type", r: (r: any) => r.resource_type }, { h: "Identifier", r: (r: any) => <code>{r.resource_id}</code>, w: "40%" },
          { h: "Region", r: (r: any) => r.region ?? "Not in the identifier" }, { h: "Owner, as tagged", r: (r: any) => r.owner ?? "Not stated" },
          { h: "Type on AI list", r: (r: any) => r.type_on_ai_list ? "Yes" : "No" },
          { h: "Last listed, as stated", r: (r: any) => <>{when(r.last_exported_at)}{r.not_in_newest_export && <div className="small">Not in the newest export of this account</div>}</> },
        ]} />
        {d.next_cursor && <p className="muted small">More identifiers exist than the 100 shown.</p>}
        <CloudLinks provider={provider} account={account} resources={d.items} can={can} />
      </section>
    )}</Async>
  );
}

/** Requests that raised an alert. Selecting one shows related records, including counter-evidence. */
function Incident() {
  const q = useFetch("/ai/decisions?limit=50&outcome=DENY");
  const [sel, setSel] = useState<string | null>(null);
  return (
    <>
      <p className="muted small">Denied requests among the newest 50 that raised an alert. Incidents themselves, with evidence and timeline, are under <a href="#/incidents">Incidents</a>; an alert becomes one only when a person opens it in <a href="#/alerts">Alert triage</a>.</p>
      <Async q={q} empty="No denied request is on record.">{(d) => {
        const items = d.items.filter((r: any) => r.alert_id);
        return items.length === 0 ? <p className="state">None of the denied requests shown raised an alert.</p> : (
          <Table caption="Denied requests that raised an alert" rows={items} selected={sel} onRow={(r: any) => setSel(r.id)} cols={[
            { h: "Request", r: (r: any) => <code>{r.request_id}</code> }, { h: "Agent", r: (r: any) => r.agent_ref },
            { h: "Asked for", r: (r: any) => refs(r) }, { h: "Reason", r: (r: any) => r.reason_codes.join(", ") },
            { h: "Decided", r: (r: any) => when(r.decided_at) },
          ]} />
        );
      }}</Async>
      {sel && q.data?.items.find((r: any) => r.id === sel)?.alert_id && <Related alertId={q.data.items.find((r: any) => r.id === sel).alert_id} key={sel} />}
    </>
  );
}

function Runs() {
  const q = useFetch("/ai/runs?limit=50");
  const [sel, setSel] = useState<string | null>(null);
  return (
    <>
      <Async q={q} empty="No agent runs are on record. Runs appear when a collector sends ai.event.v1 records.">{(d) => (
        <Table caption="Agent runs" rows={d.items} selected={sel} onRow={(r: any) => setSel(r.id)} cols={[
          { h: "Run", r: (r: any) => <code>{r.external_id}</code> },
          { h: "Agent", r: (r: any) => r.agent_ref ?? "—" },
          { h: "Status", r: (r: any) => <State v={r.status} /> },
          { h: "Events", r: (r: any) => r.events },
          { h: "Decisions", r: (r: any) => r.decisions },
          { h: "Deny decisions", r: (r: any) => r.denied },
          { h: "Last event", r: (r: any) => when(r.last_event_at) },
        ]} />
      )}</Async>
      {sel && <Run id={sel} key={sel} />}
    </>
  );
}

function Run({ id }: { id: string }) {
  const q = useFetch(`/ai/runs/${id}`);
  return (
    <Async q={q}>{(d) => (
      <div className="card" data-testid="ai-run">
        <h2>Run <code>{d.run.external_id}</code></h2>
        <KV items={[["Agent", d.run.agent_ref], ["Task", d.run.task_ref], ["Started, as reported", when(d.run.started_at)], ["Ended, as reported", d.run.ended_at ? when(d.run.ended_at) : "Not reported"], ["Status", <State v={d.run.status} />]]} />
        <h3>What the record does not show</h3>
        {d.gaps.length === 0 ? <p className="muted">{d.truncated ? "No gap in the records read. The run has more records than were read, so this is not \"none\"." : "No gap was found in this run's records."}</p>
          : <ul data-testid="ai-gaps">{d.gaps.map((g: any, i: number) => <li key={i}><span className="tag">{g.code.replace(/_/g, " ")}</span> {g.text}</li>)}</ul>}
        <h3>Timeline</h3>
        <p className="muted small">"Reported" comes from a collector and is not verified here. "Decided here" is this service's own record. A decision is not an observation of what happened afterwards.</p>
        <Strip timeline={d.timeline} />
        <ol className="timeline">
          {d.timeline.map((t: any, i: number) => (
            <li key={i}>
              <time>{when(t.at)}</time><span className={`tag k-${t.kind}`}>{KIND[t.kind] ?? t.kind}</span> <strong>{t.what}</strong>
              {t.request_id && <> <code>{t.request_id}</code></>} <span className="muted">{refs(t.detail)}</span>
              {t.detail.reason_codes && <> · reason <code>{t.detail.reason_codes.join(", ")}</code></>}
              {t.detail.content_flags?.length > 0 && <> · collector flags (advisory, not used to decide): <code>{t.detail.content_flags.join(", ")}</code></>}
              {t.detail.summary && <> · {t.detail.summary}</>}
              {t.detail.alert_id && <> · <a href="#/alerts">alert raised</a></>}
              <div className="muted small">{t.status_text}</div>
            </li>
          ))}
        </ol>
        {d.truncated && <p className="state" role="status">The timeline is cut at its limit; older or later records exist.</p>}
      </div>
    )}</Async>
  );
}

function Decisions() {
  const [outcome, setOutcome] = useSession("ai.outcome", "");
  const q = useFetch(`/ai/decisions?limit=50${outcome ? `&outcome=${outcome}` : ""}`);
  const [sel, setSel] = useState<string | null>(null);
  return (
    <>
      <div className="filters">
        <label>Outcome <select value={outcome} onChange={(e) => setOutcome(e.target.value)}>
          <option value="">Any</option><option>ALLOW</option><option>DENY</option><option>REQUIRE_REVIEW</option>
        </select></label>
      </div>
      <Async q={q} empty="No decisions are on record. In OBSERVE mode proposed actions are not evaluated.">{(d) => (
        <Table caption="Authorization decisions" rows={d.items} selected={sel} onRow={(r: any) => setSel(r.id)} cols={[
          { h: "Decided", r: (r: any) => when(r.decided_at) },
          { h: "Request", r: (r: any) => <code>{r.request_id}</code> },
          { h: "Agent", r: (r: any) => r.agent_ref },
          { h: "Asked for", r: refs },
          { h: "Outcome", r: (r: any) => <State v={decisionWord(r.mode, r.outcome)} /> },
          { h: "Reason", r: (r: any) => <code>{r.reason_codes[0]}</code> },
          { h: "Mode", r: (r: any) => r.mode },
        ]} />
      )}</Async>
      {sel && <Decision id={sel} key={sel} />}
    </>
  );
}

function Decision({ id }: { id: string }) {
  const q = useFetch(`/ai/decisions/${id}`);
  return (
    <Async q={q}>{(d) => (
      <div className="card" data-testid="ai-decision">
        <h2>Request <code>{d.request_id}</code>: {d.what_happened}</h2>
        <KV items={[
          ["Policy version", <code>{d.policy_version}</code>],
          ["Reason", <code>{d.reason_codes.join(", ")}</code>],
          ["Request digest", <code title={d.request_digest}>{short(d.request_digest, 16)}</code>],
          ["Agent", d.agent_ref], ["Asked for", refs(d)], ["Delegation", d.delegation_ref], ["Task", d.task_ref],
          ["Demo tool", d.local_effect ? `${d.local_effect.kind}: ${d.local_effect.summary}` : "Nothing ran"],
          ["Review", d.review ? <State v={d.review.status} /> : "None"],
          ["Alert", d.alert_id ? <a href="#/alerts">Raised; see Alert triage</a> : "None"],
        ]} />
        {d.superseded_by_newer_policy && <div className="banner warn" role="status">Decided under an earlier policy version. It is shown as decided then, not re-evaluated.</div>}
        {d.alert_id && <Related alertId={d.alert_id} />}
        <h3>Facts the decision used</h3>
        <p className="muted small">These come from this tenant's own inventory and delegation records, not from anything the request or a document said.</p>
        <pre className="small">{JSON.stringify(d.facts, null, 2)}</pre>
      </div>
    )}</Async>
  );
}

const CONTAINMENT_STATE: Record<string, string> = { proposed: "Proposed", authorized: "Authorized, not applied", authorization_expired: "Authorization expired",
  rejected: "Rejected", withdrawn: "Withdrawn", applied: "In effect", lease_ended: "Lease ended, not closed", released: "Released, not verified",
  verified: "Verified", verification_failed: "Verification failed" };

/** Pause one agent locally: proposed with evidence and a what-if, authorized by someone else, applied for a lease, released, verified. */
function Containment({ me }: { me: Me }) {
  const q = useFetch("/ai/containment");
  const cat = useFetch("/ai/containment/actions");
  const denied = useFetch("/ai/decisions?outcome=DENY&limit=100");
  const sims = useFetch("/ai/simulations?limit=100");
  const act = useAction();
  const role = me.user.role;
  const operate = role === "analyst" || role === "tenant_admin";
  const authorize = role === "approver" || role === "tenant_admin";
  const verifyRole = authorize || role === "auditor";
  const [pick, setPick] = useState("");
  const [sim, setSim] = useState("");
  const [reason, setReason] = useState("");
  const [lease, setLease] = useState(30);
  const [open, setOpen] = useState<string | null>(null);
  const [kind, setKind] = useState<"pause_agent" | "suspend_delegation" | "block_agent_tool" | "route_to_manual_review">("pause_agent");
  const withAlert = (denied.data?.items ?? []).filter((d: any) => d.alert_id && !["agent_paused_by_containment", "delegation_suspended_by_containment", "tool_blocked_for_agent_by_containment"].includes(d.reason_codes?.[0]));
  const chosen = withAlert.find((d: any) => d.id === pick);
  const limit = useFetch(chosen ? `/ai/autonomy?agent_ref=${encodeURIComponent(chosen.agent_ref)}` : null);
  // A suspension needs a request that named a delegation; its what-if is that delegation being unavailable.
  const narrow = kind === "suspend_delegation" && !!chosen?.delegation_ref;
  // A tool block denies only this agent's requests that name the tool; its what-if is that tool being unavailable to this agent.
  const tool = kind === "block_agent_tool" && !!chosen?.tool_ref;
  // Routing to review makes nothing unavailable; it names the what-if of the pause: the most that could stop, if nobody reviewed.
  const route = kind === "route_to_manual_review";
  const scenario = chosen ? (narrow ? { kind: "revoked_delegation", ref: chosen.delegation_ref } : tool ? { kind: "agent_tool_unavailable", ref: chosen.tool_ref, agent_ref: chosen.agent_ref }
    : { kind: "paused_agent", ref: chosen.agent_ref }) : null;
  const target = chosen ? (narrow ? `delegation ${chosen.delegation_ref}` : tool ? `tool ${chosen.tool_ref}` : chosen.agent_ref) : "";
  const fitting = (sims.data?.items ?? []).filter((s: any) => scenario && s.scenario?.kind === scenario.kind && s.scenario?.ref === scenario.ref
    && (s.scenario?.agent_ref ?? null) === ((scenario as any).agent_ref ?? null));
  const step = (c: any, what: string, body: any, done: string) => act.run(async () => {
    try { await api(`/ai/containment/${c.id}/${what}`, { method: "POST", body: { ...body, expected_version: c.version } }); } finally { q.reload(); }
    return done;
  });
  const whatIf = () => act.run(async () => {
    const s = await api("/ai/simulations", { method: "POST", body: { scenario } });
    sims.reload(); setSim(s.id);
    return `What-if ${short(s.id)} stored: what the declared records say would stop if ${narrow ? `${target} were unavailable` : tool ? `${target} were unavailable to ${chosen.agent_ref}` : `${target} were paused`}. It is not a prediction.`;
  });
  const propose = () => act.run(async () => {
    await api("/ai/containment", { method: "POST", body: { action: narrow ? "suspend_delegation" : tool ? "block_agent_tool" : route ? "route_to_manual_review" : "pause_agent", agent_ref: chosen.agent_ref,
      ...(narrow ? { delegation_ref: chosen.delegation_ref } : {}), ...(tool ? { tool_ref: chosen.tool_ref } : {}), alert_id: chosen.alert_id, simulation_id: sim,
      reason, lease_minutes: lease, idempotency_key: `ui-${chosen.id.slice(0, 8)}-${Date.now()}` } });
    q.reload(); setReason(""); setPick(""); setSim("");
    return "Proposed. Nothing is paused, suspended, blocked or held: another person has to authorize it, and then it has to be applied.";
  });
  const probe = (p: any, label: string) => p ? <li>{label}: <code>{p.action}</code> on <code>{p.resource_ref ?? "no record"}</code> (request <code>{p.request_id}</code>),
    {" "}decided {p.decided_then} then, evaluated <strong>{p.evaluated_now}</strong> now{p.reason_now ? ` (${p.reason_now})` : ""}.</li> : <li>{label}: no stored request to evaluate.</li>;
  return (
    <div data-testid="containment">
      <Async q={cat}>{(c) => (<div className="banner" role="note">
        <strong>Local containment.</strong> {c.note} Gateway mode: {c.gateway_mode}. {c.can_apply_now ? "A pause can be applied." : "A pause can be proposed and authorized, but applied only in LOCAL_ENFORCE."}
        {" "}Implemented actions: pause one agent, suspend one of its delegations, block one tool for it, or hold its requests for a second person's review, for at most 240 minutes. Named but not implemented: {c.actions.filter((a: any) => !a.implemented).map((a: any) => a.id.replaceAll("_", " ")).join(", ")}.
      </div>)}</Async>
      {act.status}
      {operate && <section className="card">
        <h3>Propose a containment</h3>
        <p><label>Evidence: a denied request that raised an alert{" "}
          <select value={pick} onChange={(e) => { setPick(e.target.value); setSim(""); }}>
            <option value="">Choose a denied request</option>
            {withAlert.map((d: any) => <option key={d.id} value={d.id}>{d.agent_ref}: {d.action} ({d.reason_codes?.[0]}), {when(d.decided_at)}</option>)}
          </select></label></p>
        {denied.data && withAlert.length === 0 && <p className="muted">No denied request with an alert is stored, so there is nothing to base a pause on.</p>}
        {chosen && limit.data?.agent && <p data-testid="autonomy-ceiling" className="small">Most this application may do by itself for {chosen.agent_ref} now:{" "}
          <strong>{limit.data.agent.level}, {limit.data.agent.name}</strong>.{" "}
          {limit.data.agent.caps.length ? limit.data.agent.caps.join(" ") : "Applying a containment is within it, after another person authorizes it."}
          {limit.data.agent.inputs.safety_class !== "standard" && " A containment cannot be proposed for this agent."}</p>}
        {chosen && <>
          <fieldset><legend>What to contain</legend>
            <label><input type="radio" name="containment-kind" checked={kind === "pause_agent"} onChange={() => { setKind("pause_agent"); setSim(""); }} /> Pause the agent {chosen.agent_ref}: every request it sends here is denied</label><br />
            <label><input type="radio" name="containment-kind" disabled={!chosen.delegation_ref} checked={kind === "suspend_delegation"} onChange={() => { setKind("suspend_delegation"); setSim(""); }} /> Suspend only {chosen.delegation_ref ? `delegation ${chosen.delegation_ref}` : "its delegation (this request named none)"}: the agent's other delegations keep working</label><br />
            <label><input type="radio" name="containment-kind" disabled={!chosen.tool_ref} checked={kind === "block_agent_tool"} onChange={() => { setKind("block_agent_tool"); setSim(""); }} /> Block only tool {chosen.tool_ref} for this agent: its other requests, and other agents' use of the tool, are not affected</label><br />
            <label><input type="radio" name="containment-kind" checked={route} onChange={() => { setKind("route_to_manual_review"); setSim(""); }} /> Hold the requests of {chosen.agent_ref} for review: what this service would allow waits for a second person; what it would deny stays denied</label>
          </fieldset>
          {route && <p className="muted small">No what-if models a hold. The what-if named here is the pause of {chosen.agent_ref}: what would stop if nobody reviewed a held request, the most that could be lost and not what the hold does.</p>}
          <p><label>What-if of {narrow ? `${target} being unavailable` : tool ? `${target} being unavailable to ${chosen.agent_ref}` : `pausing ${chosen.agent_ref}`}{" "}
            <select value={sim} onChange={(e) => setSim(e.target.value)}>
              <option value="">{fitting.length ? "Choose a stored what-if" : "None stored yet"}</option>
              {fitting.map((s: any) => <option key={s.id} value={s.id}>{short(s.id)}, {when(s.created_at)}</option>)}
            </select></label>{" "}<button disabled={act.busy} onClick={whatIf}>Run a what-if now</button></p>
          <p><label>Reason <input value={reason} maxLength={1000} onChange={(e) => setReason(e.target.value)} style={{ minWidth: "28rem" }} /></label></p>
          <p><label>Lease{" "}<select value={lease} onChange={(e) => setLease(Number(e.target.value))}>{[15, 30, 60, 120, 240].map((m) => <option key={m} value={m}>{m} minutes</option>)}</select></label>
            {" "}<button className="primary" disabled={act.busy || !sim || !reason.trim() || (limit.data?.agent && limit.data.agent.inputs.safety_class !== "standard")} onClick={propose}>{narrow ? `Propose suspending ${target}` : tool ? `Propose blocking ${target} for ${chosen.agent_ref}` : route ? `Propose holding requests of ${chosen.agent_ref} for review` : `Propose pausing ${chosen.agent_ref}`}</button></p>
        </>}
      </section>}
      <Async q={q}>{(d) => d.items.length === 0 ? <p className="muted">No containment has been proposed.</p> : (<>
        <p>In effect now: <strong>{d.in_effect}</strong> of {d.total} recorded.</p>
        <Table caption="Containments" rows={d.items} selected={open} onRow={(r: any) => setOpen(open === r.id ? null : r.id)} cols={[
          { h: "Proposed", r: (r: any) => when(r.created_at) },
          { h: "Agent", r: (r: any) => r.agent_ref },
          { h: "What", r: (r: any) => r.delegation_ref ? `Suspension of delegation ${r.delegation_ref}` : r.tool_ref ? `Block of tool ${r.tool_ref} for the agent` : r.action === "route_to_manual_review" ? "Requests held for review" : "Pause of the agent" },
          { h: "State", r: (r: any) => <span className="tag" data-testid={`containment-state-${r.delegation_ref ?? r.tool_ref ?? (r.action === "route_to_manual_review" ? `review-${r.agent_ref}` : r.agent_ref)}`}>{CONTAINMENT_STATE[r.state] ?? r.state}</span> },
          { h: "Lease", r: (r: any) => r.applied_at ? `${when(r.applied_at)} to ${when(r.expires_at)}` : `${r.lease_minutes} minutes, not started` },
          { h: "By", r: (r: any) => [r.proposed_by_email && `proposed ${r.proposed_by_email}`, r.decided_by_email && `decided ${r.decided_by_email}`, r.verified_by_email && `verified ${r.verified_by_email}`].filter(Boolean).join("; ") },
          { h: "", r: (r: any) => <span onClick={(e) => e.stopPropagation()}>
            {r.state === "proposed" && (authorize && r.proposed_by !== me.user.id ? <>
              <button disabled={act.busy} onClick={() => step(r, "decision", { decision: "approve" }, r.delegation_ref ? "Authorized. Nothing is suspended until it is applied." : r.tool_ref ? "Authorized. Nothing is blocked until it is applied." : r.action === "route_to_manual_review" ? "Authorized. Nothing is held until it is applied." : "Authorized. Nothing is paused until it is applied.")}>Authorize</button>{" "}
              <button disabled={act.busy} onClick={() => step(r, "decision", { decision: "reject" }, "Rejected.")}>Reject</button></>
              : <span className="muted">{r.proposed_by === me.user.id ? "You proposed this; someone else decides" : "Needs an approver"}</span>)}
            {r.state === "authorized" && operate && <button disabled={act.busy} onClick={() => step(r, "apply", {}, r.action === "route_to_manual_review" ? `Applied. Requests of ${r.agent_ref} that this service would allow wait for a second person's review until the lease ends or it is released.` : `Applied. Requests of ${r.agent_ref}${r.delegation_ref ? ` under delegation ${r.delegation_ref}` : r.tool_ref ? ` that name tool ${r.tool_ref}` : ""} sent to this service are denied until the lease ends or it is released.`)}>{r.delegation_ref ? "Apply the suspension" : r.tool_ref ? "Apply the tool block" : r.action === "route_to_manual_review" ? "Apply the hold" : "Apply the pause"}</button>}
            {(r.state === "applied" || r.state === "lease_ended") && operate && <button disabled={act.busy} onClick={() => step(r, "release", {}, "Released. The stored records decide again; verify the result.")}>{r.state === "applied" ? "Release now" : "Close"}</button>}
            {(r.state === "released" || r.state === "verification_failed") && (verifyRole && r.applied_by !== me.user.id
              ? <button disabled={act.busy} onClick={() => step(r, "verify", {}, "Verification recorded.")}>Verify</button>
              : <span className="muted">{r.applied_by === me.user.id ? "You applied this; someone else verifies" : "Needs an approver or auditor"}</span>)}
            {(r.state === "proposed" || r.state === "authorized") && operate && <>{" "}<button disabled={act.busy} onClick={() => step(r, "withdraw", {}, "Withdrawn.")}>Withdraw</button></>}
          </span> },
        ]} />
        {d.items.filter((r: any) => r.id === open).map((r: any) => (
          <section className="card" key={r.id} data-testid="containment-detail">
            <h3>{r.delegation_ref ? `Suspension of delegation ${r.delegation_ref} (agent ${r.agent_ref})` : r.tool_ref ? `Block of tool ${r.tool_ref} for ${r.agent_ref}` : r.action === "route_to_manual_review" ? `Requests of ${r.agent_ref} held for review` : `Pause of ${r.agent_ref}`}: {CONTAINMENT_STATE[r.state] ?? r.state}</h3>
            <KV items={[["Reason given", r.reason], ["Evidence", `alert "${r.alert_title}" (${r.alert_rule})`], ["What-if", short(r.simulation_id)],
              ["Next", r.next ?? "Nothing further."], ["Outside this application", "Nothing was changed"]]} />
            {r.applied_check && <><h4>Check when it was applied</h4><ul>{probe(r.applied_check.permitted, "A request allowed before")}{r.delegation_ref && probe(r.applied_check.other_delegation, "A request under another delegation, which must be left alone")}{r.tool_ref && probe(r.applied_check.other_tool, "A request of the agent with another tool, which must be left alone")}</ul>
              <p className="muted small">{r.applied_check.effect_confirmed === true ? (r.delegation_ref ? "The suspension had its effect on that request and changed nothing under another delegation." : r.tool_ref ? "The block had its effect on that request and changed nothing for another tool." : r.action === "route_to_manual_review" ? "The hold had its effect on that request: it would wait for a review." : "The pause had its effect on that request.") : r.applied_check.note}</p></>}
            {r.verification && <><h4>Verification: {r.verification.verdict}</h4><p>{r.verification.why}</p>
              <ul>{probe(r.verification.permitted, r.delegation_ref ? "Permitted before the suspension" : r.tool_ref ? "Permitted before the tool block" : r.action === "route_to_manual_review" ? "Permitted before the hold" : "Permitted before the pause")}{probe(r.verification.prohibited, "The denied request of the alert")}</ul>
              <p className="muted small">{r.verification.how} Does not show: {r.verification.does_not_show}</p></>}
          </section>))}
      </>)}</Async>
    </div>
  );
}

// Why a request waits: the first reason code of the stored decision the review belongs to.
const HELD_BECAUSE: Record<string, string> = {
  new_destination_needs_review: "It would send public data to a destination nobody has approved yet",
  held_for_review_by_containment: "A containment holds this agent's requests for review; this service would otherwise allow it",
};

function Reviews({ me }: { me: Me }) {
  const q = useFetch("/ai/reviews?limit=50");
  const act = useAction();
  const can = me.user.role === "approver" || me.user.role === "tenant_admin";
  const decide = (r: any, decision: string) => act.run(async () => {
    await api(`/ai/reviews/${r.id}/decision`, { method: "POST", body: { decision, expected_version: r.version } });
    q.reload();
    return decision === "approve" ? "Approved. This releases one identical request once; it runs nothing by itself." : "Rejected.";
  });
  return (
    <>
      <p className="muted">A request held for review can be released only by a second person, and only for the identical request under the same policy version.</p>
      {act.status}
      <Async q={q} empty="No request is waiting for review.">{(d) => (
        <Table caption="Reviews" rows={d.items} cols={[
          { h: "Requested", r: (r: any) => when(r.created_at) },
          { h: "Agent", r: (r: any) => r.agent_ref },
          { h: "Asked for", r: refs },
          { h: "Held because", r: (r: any) => HELD_BECAUSE[r.held_because] ?? r.held_because ?? "not recorded" },
          { h: "Status", r: (r: any) => <State v={r.expired ? "expired" : r.consumed_at ? "used" : r.status} /> },
          { h: "Expires", r: (r: any) => when(r.expires_at) },
          { h: "", r: (r: any) => r.status !== "pending" || r.expired ? null : !can ? <span className="muted">Needs an approver</span>
            : r.requested_by === me.user.id ? <span className="muted">You requested this; someone else decides</span> : (
              <>
                <button disabled={act.busy} onClick={() => decide(r, "approve")}>Approve once</button>{" "}
                <button disabled={act.busy} onClick={() => decide(r, "reject")}>Reject</button>
              </>
            ) },
        ]} />
      )}</Async>
    </>
  );
}

// A filtered list read page by page from the server: the filter is applied to every record, not to the rows already loaded.
function usePaged(path: string) {
  const first = useFetch(path);
  const [more, setMore] = useState<any[]>([]);
  const [cursor, setCursor] = useState<string | null | undefined>(undefined);
  const [busy, setBusy] = useState(false);
  useEffect(() => { setMore([]); setCursor(undefined); }, [path]);
  const next: string | null = cursor === undefined ? first.data?.next_cursor ?? null : cursor;
  const load = async () => {
    if (!next) return;
    setBusy(true);
    try { const d = await api(`${path}&cursor=${encodeURIComponent(next)}`); setMore((m) => [...m, ...d.items]); setCursor(d.next_cursor ?? null); } finally { setBusy(false); }
  };
  return { first, more, next, load, busy };
}

function More({ p, shown, what }: { p: ReturnType<typeof usePaged>; shown: number; what: string }) {
  return (
    <p className="muted small" aria-live="polite" data-testid={`more-${what}`}>
      {shown} {what} shown{p.next ? "; more match." : "; no more match."} {p.next && <button disabled={p.busy} onClick={p.load}>Load more</button>}
    </p>
  );
}

function Inventory() {
  const [status, setStatus] = useSession("ai.inv.status", "");
  const [approval, setApproval] = useSession("ai.inv.approval", "");
  const [toolStatus, setToolStatus] = useSession("ai.inv.tool", "");
  const agents = usePaged(`/ai/assets?limit=50${status ? `&status=${status}` : ""}${approval ? `&approval_state=${approval}` : ""}`);
  const tools = usePaged(`/ai/tools?limit=50${toolStatus ? `&status=${toolStatus}` : ""}`);
  const filtered = !!(status || approval);
  return (
    <>
      <h2>Agents</h2>
      <div className="filters">
        <label>Status <select data-testid="inv-status" value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="">Any</option><option value="active">active</option><option value="suspended">suspended</option><option value="retired">retired</option></select></label>
        <label>Approval <select data-testid="inv-approval" value={approval} onChange={(e) => setApproval(e.target.value)}>
          <option value="">Any</option><option value="approved">approved</option><option value="pending">pending</option><option value="revoked">revoked</option></select></label>
        <span className="muted small">Filters are applied to every registered agent, 50 at a time.</span>
      </div>
      <Async paged q={agents.first} empty={filtered ? "No registered agent matches these filters." : "No AI agent is registered."}>{(d) => (
        <>
          <Table caption="AI agents" rows={[...d.items, ...agents.more]} cols={[
            { h: "Agent", r: (r: any) => <>{r.name} <code>{r.external_id}</code> <Label v={r.data_label} /></> },
            { h: "Owner", r: (r: any) => r.owner ?? "—" },
            { h: "Runs on", r: (r: any) => <a href={`#/assets/${r.asset_id}`}>{r.asset_name}</a> },
            { h: "Model", r: (r: any) => [r.model_provider, r.model_name, r.model_version].filter(Boolean).join(" / ") || "—" },
            { h: "Status", r: (r: any) => <><State v={r.status} /> <State v={r.approval_state} /></> },
            { h: "Last event", r: (r: any) => r.last_seen_at ? when(r.last_seen_at) : "Never reported" },
          ]} />
          <More p={agents} shown={d.items.length + agents.more.length} what="agents" />
        </>
      )}</Async>
      <h2>Tools</h2>
      <p className="muted small">A tool version can be used only while it is approved and the manifest digest reported with a request matches the registered one.</p>
      <div className="filters">
        <label>Tool status <select data-testid="inv-tool-status" value={toolStatus} onChange={(e) => setToolStatus(e.target.value)}>
          <option value="">Any</option><option value="approved">approved</option><option value="pending">pending</option><option value="suspended">suspended</option></select></label>
      </div>
      <Async paged q={tools.first} empty={toolStatus ? "No registered tool version has this status." : "No tool is registered."}>{(d) => (
        <><Table caption="AI tools" rows={[...d.items, ...tools.more]} cols={[
          { h: "Tool", r: (r: any) => <>{r.name} <code>{r.external_id}</code></> },
          { h: "Version", r: (r: any) => r.tool_version },
          { h: "Actions", r: (r: any) => r.actions.join(", ") },
          { h: "Manifest", r: (r: any) => <code title={r.manifest_sha256}>{short(r.manifest_sha256, 12)}</code> },
          { h: "Status", r: (r: any) => <State v={r.status} /> },
        ]} /><More p={tools} shown={d.items.length + tools.more.length} what="tool versions" /></>
      )}</Async>
    </>
  );
}

/** Whether this tenant refuses unsigned AI event batches. Off unless the tenant administrator turns it on. */
const COVERAGE_WORD: Record<string, string> = { UNKNOWN: "Unknown", UNMAPPED: "Nothing", MAPPED: "Listed", PLANNED: "Planned", IMPLEMENTED: "Can be received",
  FIXTURE_TESTED: "Tested on fixtures", SHADOW_EVALUATED: "Shadow evaluated", INDEPENDENTLY_VALIDATED: "Independently validated",
  OPERATIONALLY_APPROVED: "Approved for operation", NOT_APPLICABLE: "Not applicable", DEPRECATED: "Deprecated" };
const COVERAGE_COLS: [string, string][] = [["telemetry", "Records"], ["detection", "Detection"], ["prevention", "Prevention"], ["containment", "Containment"],
  ["recovery", "Recovery"], ["mapping", "Framework links"]];

/** The internal AI risk taxonomy: 80 categories, each dimension derived from named, tested controls. No single figure. */
/** Record the tenant's own statement about one category. Shown to the roles that may record one. */
function CategoryStatement({ me, category, q }: { me: Me; category: any; q: any }) {
  const act = useAction();
  const now = q.data?.items?.[category.id];
  const [owner, setOwner] = useState("");
  const [risk, setRisk] = useState("not_assessed");
  const [na, setNa] = useState(false);
  const [reason, setReason] = useState("");
  if (!["approver", "tenant_admin"].includes(me.user.role)) return null;
  const save = () => act.run(async () => {
    await api("/ai/coverage/statements", { method: "POST", body: { category_id: category.id, owner: owner.trim() || null, residual_risk: na ? "not_assessed" : risk, not_applicable: na, reason } });
    q.reload(); setReason("");
    return "Statement recorded. It is your statement; the platform's states above are unchanged.";
  });
  return (
    <div data-testid="category-statement" className="form">
      <h4>{now ? "Record a newer statement" : "Record your organisation's statement"}</h4>
      <p className="muted small">An owner, how you rate what remains, or that this category does not apply here, with your reason. It is one person's statement:
        it changes none of the states above and nothing in detection or decisions reads it. Earlier statements are kept.</p>
      <label>Owner{" "}<input value={owner} onChange={(e) => setOwner(e.target.value)} maxLength={200} aria-label="Category owner" /></label>{" "}
      <label>What remains{" "}
        <select value={risk} onChange={(e) => setRisk(e.target.value)} disabled={na} aria-label="Residual risk">
          <option value="not_assessed">Not assessed</option><option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option>
        </select></label>{" "}
      <label><input type="checkbox" checked={na} onChange={(e) => setNa(e.target.checked)} /> Does not apply to us</label>{" "}
      <label>Reason{" "}<input value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} size={50} aria-label="Reason for the statement" /></label>{" "}
      <button className="btn" disabled={act.busy || reason.trim().length < 10} onClick={save}>Record statement</button>
      {act.status}
    </div>
  );
}

/** The tenant's own mappings for one category: state, who, and a form to state or review one. */
function CategoryMappings({ me, category, q }: { me: Me; category: any; q: any }) {
  const act = useAction();
  const [fw, setFw] = useState("");
  const [item, setItem] = useState("");
  const [reason, setReason] = useState("");
  const fwq = useFetch(fw ? "/ai/frameworks" : null);
  const mine = (q.data?.items ?? []).filter((m: any) => m.category_id === category.id);
  const canState = ["analyst", "tenant_admin"].includes(me.user.role), canReview = ["approver", "tenant_admin"].includes(me.user.role);
  const send = (path: string, m: any, extra: any, done: string) => act.run(async () => {
    await api(`/ai/coverage/mappings${path}`, { method: "POST", body: { category_id: category.id, framework: m.framework, item: m.item, reason, ...extra } });
    q.reload(); setReason("");
    return done;
  });
  const records = fwq.data?.frameworks?.find((f: any) => f.id === fw)?.items ?? [];
  return (
    <div data-testid="category-mappings">
      <h4>Your organisation's mappings to framework records</h4>
      <p className="muted small">A mapping is a statement by a person here that this category relates to a record of a listed framework, and where accepted, another person's agreement.
        The platform ships none. It is not evidence, conformance or coverage, and nothing in detection or decisions reads it.</p>
      {mine.length === 0 ? <p className="muted">No mapping has been stated for this category.</p> : <Table caption="Mappings" rows={mine} cols={[
        { h: "Record", r: (m: any) => `${m.item} ${m.item_title}` },
        { h: "Framework", r: (m: any) => `${m.framework} (${m.stated_for.framework_version})` },
        { h: "State", r: (m: any) => <span data-testid={`mapping-state-${m.item}`}>{m.status === "accepted" ? "Accepted by a second person" : m.status === "proposed" ? "Proposed, not reviewed" : m.status === "rejected" ? "Rejected" : "Withdrawn"}
          {m.flags.includes("not_in_version_in_use") && "; the list in use no longer holds this record"}
          {m.flags.includes("stated_for_another_framework_version") && "; stated for another version of the framework"}
          {m.flags.includes("stated_for_an_earlier_category_list") && "; stated for an earlier category list"}</span> },
        { h: "Last entry", r: (m: any) => `${m.by ?? "unknown"}, ${when(m.at)}: ${m.reason}` },
        { h: "", r: (m: any) => <>
          {m.status === "proposed" && canReview && m.proposed_by_id !== me.user.id && <>
            <button className="btn" disabled={act.busy || reason.trim().length < 10} onClick={() => send("/review", m, { decision: "accepted" }, "Mapping accepted.")}>Accept</button>{" "}
            <button className="btn" disabled={act.busy || reason.trim().length < 10} onClick={() => send("/review", m, { decision: "rejected" }, "Mapping rejected.")}>Reject</button>{" "}</>}
          {m.status === "proposed" && m.proposed_by_id === me.user.id && <span className="muted small">Another person reviews it. </span>}
          {["proposed", "accepted"].includes(m.status) && (canState || canReview) && <button className="btn" disabled={act.busy || reason.trim().length < 10} onClick={() => send("/withdraw", m, {}, "Mapping withdrawn.")}>Withdraw</button>}
        </> },
      ]} />}
      {(canState || canReview) && <div className="form">
        {canState && <>
          <label>Framework{" "}
            <select value={fw} onChange={(e) => { setFw(e.target.value); setItem(""); }} aria-label="Framework">
              <option value="">Choose</option>
              {(q.data?.frameworks ?? []).map((f: any) => <option key={f.id} value={f.id}>{f.id} ({f.version}, {f.records} records)</option>)}
            </select></label>{" "}
          <label>Record{" "}
            <select value={item} onChange={(e) => setItem(e.target.value)} aria-label="Framework record" disabled={!fw}>
              <option value="">Choose</option>
              {records.map((r: any) => <option key={r.id} value={r.id}>{r.id} {r.title}</option>)}
            </select></label>{" "}</>}
        <label>Reason (for a new mapping, a review or a withdrawal){" "}
          <input value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} size={50} aria-label="Reason for the mapping entry" /></label>{" "}
        {canState && <button className="btn" disabled={act.busy || !item || reason.trim().length < 10} onClick={() => send("", { framework: fw, item }, {}, "Mapping proposed. Another person reviews it.")}>Propose mapping</button>}
      </div>}
      {act.status}
    </div>
  );
}

function DomainCoverage({ me }: { me: Me }) {
  const maps = useFetch("/ai/coverage/mappings");
  const said = useFetch("/ai/coverage/statements");
  const st = (id: string) => said.data?.items?.[id];
  const RISK: Record<string, string> = { not_assessed: "Not assessed", low: "Low", medium: "Medium", high: "High" };
  const [domain, setDomain] = useState("");
  const q = useFetch(`/ai/coverage/domains${domain ? `?domain=${domain}` : ""}`);
  const [open, setOpen] = useState<string | null>(null);
  return (
    <section className="card" data-testid="domain-coverage">
      <h3>AI risk categories and what the platform does about each</h3>
      <Async q={q}>{(d) => (<>
        <p className="muted small">{d.note}</p>
        <Table caption={`Categories per state, each of ${d.categories_total}`} rows={d.dimensions.filter((x: string) => x !== "catalog").map((x: string) => ({ id: x, by: d.summary[x] }))} cols={[
          { h: "Dimension", r: (r: any) => r.id.replaceAll("_", " ") },
          { h: "Categories per state", r: (r: any) => <span data-testid={`coverage-summary-${r.id}`}>{Object.entries(r.by).map(([s, n]) => `${COVERAGE_WORD[s] ?? s}: ${n} of ${d.categories_total}`).join("; ")}</span> },
        ]} />
        <p><label>Domain{" "}<select value={domain} onChange={(e) => { setDomain(e.target.value); setOpen(null); }}>
          <option value="">All 20 domains</option>
          {d.domains.map((x: any) => <option key={x.id} value={x.id}>{x.id.slice(1)} {x.name}</option>)}
        </select></label> Showing {d.shown} of {d.categories_total} categories. Select a row for its controls, evidence and limits.</p>
        <Table caption="Categories" rows={d.categories} selected={open} onRow={(r: any) => setOpen(open === r.id ? null : r.id)} cols={[
          { h: "Category", r: (r: any) => <><strong>{r.id.slice(4)} {r.name}</strong><br /><span className="muted small">{r.domain}</span></> },
          ...COVERAGE_COLS.map(([k, h]) => ({ h, r: (r: any) => <span className={r.coverage[k].state === "UNMAPPED" ? "muted" : "tag"}>{COVERAGE_WORD[r.coverage[k].state] ?? r.coverage[k].state}</span> })),
          { h: "This tenant", r: (r: any) => r.tenant?.records_missing?.length ? "No such records sent" : r.telemetry_required.length ? "Records present" : "Nothing receivable" },
        ]} />
        {d.categories.filter((c: any) => c.id === open).map((c: any) => (
          <section className="card" key={c.id} data-testid="coverage-detail">
            <h3>{c.id.slice(4)} {c.name}</h3>
            <KV items={[["What it is", c.description], ["Applies to", c.applicable_assets], ["Lifecycle", c.lifecycle_stages], ["Known limits", c.known_limitations],
              ["Most the platform may do by itself", `${c.permitted_autonomy}: ${d.autonomy_levels[c.permitted_autonomy]}`],
              ["Owner", st(c.id)?.owner ? `${st(c.id).owner} (stated by ${st(c.id).by ?? "unknown"}, ${when(st(c.id).at)})` : "Not recorded"],
              ["Residual risk", st(c.id) ? `${st(c.id).not_applicable ? "Stated as not applicable here" : RISK[st(c.id).residual_risk]}: ${st(c.id).reason} (one person's statement${st(c.id).stated_for_an_earlier_category_list ? ", made for an earlier category list" : ""})` : "Not assessed"],
              ["Approved for operation", "No approval is recorded"],
              ["This tenant", c.tenant?.note ?? "Has sent records of every kind this category needs."]]} />
            {c.controls.length === 0 ? <p className="muted">No control of this platform addresses this category. Listing it here detects and prevents nothing.</p> : <Table caption="Controls" rows={c.controls.map((x: any) => ({ ...x, id: x.key }))} cols={[
              { h: "Dimension", r: (x: any) => x.dimension },
              { h: "What it does", r: (x: any) => x.what },
              { h: "State", r: (x: any) => `${COVERAGE_WORD[x.state] ?? x.state}${x.deployment ? ` (${x.deployment})` : ""}` },
              { h: "Evidence", r: (x: any) => x.evidence.join(", ") },
              { h: "Limit", r: (x: any) => x.limitation },
            ]} />}
            <CategoryStatement me={me} category={c} q={said} />
            <CategoryMappings me={me} category={c} q={maps} />
            {c.framework_references.length > 0 && <p className="muted small">Framework links, through its rules: {c.framework_references.map((f: any) => `${f.item} (${f.framework}, rule ${f.rule}, ${f.status === "proposed" ? "proposed, not reviewed" : f.status})`).join("; ")}.</p>}
          </section>))}
      </>)}</Async>
    </section>
  );
}

/** Make a bundle of the tenant's AI records and list the ones that are stored. Counts come from each bundle's own manifest. */
function AiExports({ me }: { me: Me }) {
  const allowed = ["analyst", "auditor", "tenant_admin"].includes(me.user.role);
  const q = useFetch(allowed ? "/ai/exports" : null);
  const act = useAction();
  const [days, setDays] = useState(30);
  const make = () => act.run(async () => {
    const e = await api("/ai/exports", { method: "POST", body: { days } });
    q.reload();
    const rows = Object.values(e.scope.files).reduce((n: number, f: any) => n + f.rows, 0);
    return `Export ${short(e.id)} made: ${rows} records in ${Object.keys(e.manifest.files).length} files, last ${days} days.${e.scope.complete ? "" : " At least one file was cut at its row limit: see scope.json in the bundle."}`;
  });
  const total = (r: any) => Object.values(r.rows).reduce((n: number, v: any) => n + v, 0);
  return (
    <section className="card" data-testid="ai-exports">
      <h3>Exports of AI records</h3>
      <p className="muted small">A bundle is a copy of the stored AI records at one moment: inventory, delegations, decisions, reviews, events, runs, documents, memory records and components,
        with a list of hashes and a keyed checksum over that list. It is not a record of what agents did: a decision is what was asked and answered here, and an event is what a source reported.
        Audit entries, purpose text, cloud listings and what-if runs are not in it; the file scope.json in every bundle names what is.</p>
      {!allowed ? <p className="muted">Making or listing exports needs the analyst, auditor or tenant administrator role.</p> : <>
        <p><label>Records with a time, from the last{" "}
          <select value={days} onChange={(e) => setDays(Number(e.target.value))}>
            {[7, 30, 90, 366].map((d) => <option key={d} value={d}>{d} days</option>)}
          </select></label>{" "}
          <button disabled={act.busy} onClick={make}>Make an export</button></p>
        {act.status}
        <Async q={q}>{(d) => (<>
          {d.items.length === 0 ? <p className="muted">No export of AI records is stored.</p> : <Table caption={`Stored exports (${d.shown} of ${d.total})`} rows={d.items} cols={[
            { h: "Made", r: (r: any) => when(r.created_at) },
            { h: "By", r: (r: any) => r.actor_email ?? "unknown" },
            { h: "Window", r: (r: any) => r.window ? `${r.window.days} days to ${when(r.window.until)}` : "not recorded" },
            { h: "Records", r: (r: any) => total(r) },
            { h: "Whole or cut", r: (r: any) => r.complete === true ? "Whole within its window" : r.complete === false ? "Cut at the row limit" : "Not recorded" },
            { h: "File", r: (r: any) => r.file_held
              ? <button onClick={() => act.run(async () => { await download(`/exports/${r.id}/download`, `acip-ai-export-${r.id}.zip`); return `Export ${short(r.id)} downloaded.`; })}>Download {short(r.id)}</button>
              : "No longer held" },
          ]} />}
          <p className="muted small">{d.note}</p>
        </>)}</Async>
      </>}
    </section>
  );
}

function IntakeSetting({ admin, keysChanged }: { admin: boolean; keysChanged: unknown }) {
  const q = useFetch("/ai/events/intake-settings", [keysChanged]);
  const act = useAction();
  return (
    <div data-testid="intake-setting">
      <h4>Unsigned event batches</h4>
      <Async q={q}>{(d) => {
        const set = (on: boolean) => act.run(async () => {
          // On a refusal the stored setting is read again, so a conflict shows what is stored.
          try { await api("/ai/events/intake-settings", { method: "PUT", body: { require_signed_batches: on, expected_version: d.version } }); } finally { q.reload(); }
          return on ? "Unsigned batches are refused from now on." : "Unsigned batches are accepted again from now on.";
        });
        return (<>
          <p><strong>Unsigned batches:</strong> <span className="tag">{d.require_signed_batches ? "Refused: only signed batches are stored" : "Accepted"}</span>
            {" "}Active collector keys: {d.active_collector_keys}.{d.updated_at ? ` Last changed ${when(d.updated_at)}.` : ""}</p>
          {d.warning && <div className="banner warn" role="note">{d.warning}</div>}
          <p className="muted small">{d.note}</p>
          {admin ? <button disabled={act.busy} onClick={() => set(!d.require_signed_batches)}>{d.require_signed_batches ? "Accept unsigned batches again" : "Refuse unsigned batches"}</button>
            : <p className="muted small">Changing this needs the tenant administrator role.</p>}
          {act.status}
        </>);
      }}</Async>
    </div>
  );
}

function MachineCredentials({ admin }: { admin: boolean }) {
  const q = useFetch("/machine-credentials");
  const b = useFetch("/ai/events/signed-batches");
  const act = useAction();
  const [name, setName] = useState("");
  const [key, setKey] = useState("");
  const [kind, setKind] = useState("collector");
  const [agent, setAgent] = useState("");
  const register = () => act.run(async () => {
    if (!name.trim() || key.trim().length !== 44) throw { code: "missing", message: "Give a name and the 44-character public key that scripts/sign_batch.py keygen printed." };
    if (kind === "agent_runtime" && !agent.trim()) throw { code: "missing", message: "An agent runtime credential names the one agent it is for. Give the agent's reference from the inventory." };
    await api("/machine-credentials", { method: "POST", body: { name: name.trim(), public_key: key.trim(), kind, ...(kind === "agent_runtime" ? { agent_ref: agent.trim() } : {}) } });
    setName(""); setKey(""); setAgent(""); q.reload();
    return kind === "agent_runtime" ? "Public key registered. Decision requests for that agent signed with its private key are evaluated from now on."
      : "Public key registered. Batches signed with its private key are accepted from now on.";
  });
  const revoke = (id: string) => act.run(async () => { await api(`/machine-credentials/${id}/revoke`, { method: "POST", body: {} }); q.reload(); return "Credential revoked. Batches already stored are kept."; });
  return (
    <section className="card" data-testid="machine-credentials">
      <h3>Machine credentials for collectors and agent runtimes</h3>
      <Async q={q}>{(d) => (
        <>
          <p className="muted small">{d.note} A collector credential can send AI events and read nothing. An agent runtime credential can ask decisions for the one agent it names, and is told the decision only. A signature is valid for {Math.round(d.window_seconds / 60)} minutes around its stated time.</p>
          {d.items.length === 0 ? <p className="state">No public key is registered, so every stored event was imported by a signed-in person and none is signed.</p> : (
            <Table caption="Registered public keys" rows={d.items} cols={[
              { h: "Name", r: (c: any) => c.name },
              { h: "Kind", r: (c: any) => c.kind === "agent_runtime" ? <>Agent runtime<div className="small">for agent <code>{c.agent_ref}</code></div></> : "Collector" },
              { h: "Credential id", r: (c: any) => <code>{c.id}</code>, w: "26%" },
              { h: "Key digest (SHA-256)", r: (c: any) => <code title={c.key_sha256}>{c.key_sha256.slice(0, 16)}…</code> },
              { h: "State", r: (c: any) => c.state === "revoked" ? `Revoked ${when(c.revoked_at)}` : "Active" },
              { h: "Signed requests stored", r: (c: any) => c.kind === "agent_runtime"
                ? (c.decisions === 0 ? "No decision" : <>{c.decisions} decision(s)<div className="small">last {when(c.last_decision_at)}</div></>)
                : (c.batches === 0 ? "No batch" : <>{c.batches} batch(es)<div className="small">last {when(c.last_batch_at)}</div></>) },
              { h: "Registered", r: (c: any) => when(c.created_at) },
              ...(admin ? [{ h: "Action", r: (c: any) => c.state === "active" ? <button disabled={act.busy} onClick={() => revoke(c.id)}>Revoke</button> : "None" }] : []),
            ]} />
          )}
        </>
      )}</Async>
      {admin ? <div className="filters">
        <label>Kind<select value={kind} onChange={(e) => setKind(e.target.value)}><option value="collector">Collector (sends events)</option><option value="agent_runtime">Agent runtime (asks decisions)</option></select></label>
        <label>Name<input value={name} onChange={(e) => setName(e.target.value)} maxLength={120} /></label>
        {kind === "agent_runtime" && <label>Agent reference (from the inventory)<input value={agent} onChange={(e) => setAgent(e.target.value)} maxLength={200} /></label>}
        <label>Ed25519 public key (base64)<input value={key} onChange={(e) => setKey(e.target.value)} maxLength={44} size={46} /></label>
        <button disabled={act.busy} onClick={register}>Register public key</button>
      </div> : <p className="muted small">Registering or revoking a key needs the tenant administrator role. The private key is made and kept on the collector or agent runtime and is never entered here.</p>}
      {admin && <p className="muted small">Make the key pair on the collector or agent runtime with <code>scripts/sign_batch.py keygen</code>. Only the public key is entered here; never paste a private key.</p>}
      {act.status}
      <IntakeSetting admin={admin} keysChanged={q.data?.items?.length} />
      <Async q={b}>{(d) => d.items.length === 0 ? <p className="muted">No signed batch has been stored.</p> : (
        <Table caption={`Newest signed batches (up to ${d.limit})`} rows={d.items} cols={[
          { h: "Received", r: (x: any) => when(x.received_at) },
          { h: "Sent, as stated", r: (x: any) => when(x.sent_at) },
          { h: "Credential", r: (x: any) => x.credential_name },
          { h: "Events", r: (x: any) => x.events },
          { h: "Stored", r: (x: any) => x.accepted },
          { h: "Repeats", r: (x: any) => x.duplicates },
          { h: "Conflicting or unreadable", r: (x: any) => x.conflicts + x.quarantined },
        ]} />
      )}</Async>
    </section>
  );
}

function Coverage() {
  const q = useFetch("/ai/coverage");
  return (
    <Async q={q}>{(d) => (
      <>
        <div className="banner warn" role="note">{d.note}</div>
        <KV items={[
          ["Agents in inventory", d.agents_in_inventory],
          ["Agents that have reported an event", d.agents_with_events],
          ["AI events set aside as unreadable or conflicting", d.quarantined_ai_events],
        ]} />
        {d.sources.length === 0 ? <p className="state">No collector has sent an event, so nothing can be said about agent activity.</p> : (<>
          <p className="muted small">{d.source_window_means}</p>
          <Table caption="Collectors" rows={d.sources} cols={[
            { h: "Collector", r: (r: any) => <code>{r.source_id}</code> },
            { h: "State", r: (r: any) => <State v={r.state} /> },
            { h: "Events", r: (r: any) => r.events_window_reached ? `${r.events.toLocaleString()} or more (newest counted)` : r.events },
            { h: "Of these, in a signed batch", r: (r: any) => r.signed_events === 0 ? "None (not signed)" : r.signed_events },
            { h: "Last event", r: (r: any) => when(r.last_event_at) },
            { h: "Last heartbeat", r: (r: any) => r.last_heartbeat_at ? when(r.last_heartbeat_at) : "None received" },
            { h: "Longest delay", r: (r: any) => r.max_lag_seconds === null ? "—" : `${r.max_lag_seconds} s` },
          ]} />
        </>)}
        <p className="muted small">A collector is shown as stale when its last heartbeat is older than {d.heartbeat_stale_after_minutes} minutes.</p>
      </>
    )}</Async>
  );
}

const RULE_STATE: Record<string, string> = { findings: "Candidates", no_finding: "No finding in what was examined", insufficient_evidence: "Insufficient evidence",
  nothing_examined: "Nothing to examine", not_evaluated: "Not evaluated" };

function Rules() {
  const [hours, setHours] = useSession("ai.rules.hours", 24);
  const q = useFetch(`/ai/rules/evaluate?hours=${hours}`);
  return (
    <>
      <div className="filters">
        <label>Window <select value={hours} onChange={(e) => setHours(Number(e.target.value))}>
          <option value={1}>Last hour</option><option value={24}>Last 24 hours</option><option value={168}>Last 7 days</option>
        </select></label>
      </div>
      <Async q={q}>{(d) => (
        <>
          <div className="banner" role="note">{d.note} Rules version <code>{d.rules_version}</code>.</div>
          {!d.complete && <div className="banner warn" role="status">The window holds more records than one evaluation reads; the result is partial.</div>}
          {d.rules.map((r: any) => (
            <div className="card" key={r.id} data-testid={`rule-${r.id}`}>
              <h3>{r.id} · {r.title} <span className="tag">{r.status.replace(/_/g, " ")}</span> <span className={`tag st st-${r.state}`}>{RULE_STATE[r.state]}</span></h3>
              {r.state === "not_evaluated" ? <p className="muted">{r.reason}</p> : (
                <>
                  <p className="muted small">Examined {r.examined} record(s). Guard: {r.guard}</p>
                  {r.findings.length > 0 && <ul>{r.findings.map((f: any) => (
                    <li key={f.dedup_key}>{f.text} <span className="muted small">{when(f.at)} · basis: {f.basis.replace(/_/g, " ")} · confidence: {f.confidence}{f.count > 1 ? ` · ${f.count} records` : ""}</span></li>
                  ))}</ul>}
                  {r.insufficient.length > 0 && <ul>{r.insufficient.map((f: any, i: number) => (
                    <li key={i} className="muted">Not decided: {f.text} <span className="small">{when(f.at)}</span></li>
                  ))}</ul>}
                </>
              )}
            </div>
          ))}
        </>
      )}</Async>
    </>
  );
}

const B_STATE: Record<string, string> = { above_usual_range: "Above usual range", within_usual_range: "Within usual range", insufficient_history: "Not enough history" };

/** Says how many entries of a cut list are not shown; empty when the list is whole. */
const more = (d: any, key: string) => d.totals[key] > d[key].length ? ` … and ${d.totals[key] - d[key].length} more not shown (${d.totals[key]} in all)` : "";

function Baselines() {
  const [aboveOnly, setAboveOnly] = useState(false);
  const q = useFetch(`/ai/baselines?days=14${aboveOnly ? "&above_only=true" : ""}`);
  return (
    <Async q={q}>{(d) => (
      <>
        <div className="banner" role="note">{d.note}</div>
        <p data-testid="baseline-totals">
          {d.agents_total} agent(s) have a record in the window; {d.agents_above_usual_range} with a count above its usual range on this day.{" "}
          {d.complete === null ? `This tenant has more records than this view reads (${d.read_limits.agent_days} agent-days, first day of ${d.read_limits.first_seen_agents} agents): the list is not complete, and an agent whose first day was not read is shown without a usual range. ` : ""}
          {d.complete === false ? `The first ${d.shown_limit} by name are shown. ` : ""}
          <label><input type="checkbox" checked={aboveOnly} onChange={(e) => setAboveOnly(e.target.checked)} /> Only those above their usual range</label>
        </p>
        <p className="muted small">{d.method} Day: {d.day}{d.partial_day ? " (not over yet)" : ""}. At least {d.min_history_days} earlier days are needed.</p>
        {d.agents.length === 0 ? <p className="state">No agent has a decision or a usage record in the last {d.window_days} days.</p> : d.agents.map((a: any) => (
          <div className="card" key={a.agent_ref} data-testid={`baseline-${a.agent_ref}`}>
            <h3>{a.agent_ref}</h3>
            <Table caption={`Usual ranges for ${a.agent_ref}`} rows={a.metrics} cols={[
              { h: "Count", r: (m: any) => m.label },
              { h: "On this day", r: (m: any) => m.value },
              { h: "Assessment", r: (m: any) => <span className={`tag st st-${m.state}`}>{B_STATE[m.state]}</span> },
              { h: "Usual", r: (m: any) => m.state === "insufficient_history" ? `${m.history_days} of ${m.needed_days} days on record` : `median ${m.median}, up to ${m.upper}${m.flat_history ? " (flat history)" : ""}` },
              { h: "Earlier days", r: (m: any) => <code>{m.history.join(" ")}</code> },
              { h: "What made up the count", r: (m: any) => m.contributing.map((c: any) => `${c.reason ?? c.action} ×${c.count}`).join(", ") || "—" },
            ]} />
          </div>
        ))}
      </>
    )}</Async>
  );
}

function Related({ alertId }: { alertId: string }) {
  const q = useFetch(`/ai/alerts/${alertId}/related`);
  return (
    <Async q={q}>{(d) => (
      <div data-testid="ai-related">
        <h3>Related records</h3>
        <p className="muted small">{d.note}</p>
        {d.related.length === 0 && <p>No related record found. That is what the stored records give; it does not show that nothing else happened.</p>}
        {d.cut_short?.length > 0 && <p className="small"><strong>Not all shown:</strong> these were cut at a limit: {d.cut_short.join("; ")}.</p>}
        <ul>{d.related.map((r: any, i: number) => (
          <li key={i}><span className={`tag k-${r.strength === "exact" ? "decided" : "reported"}`}>{r.strength}</span> <span className="muted">{r.join.replace(/_/g, " ")}</span> · {r.kind} · {r.text}
            {r.counterevidence && <span className="tag">counter-evidence</span>} <span className="muted small">{when(r.at)}</span></li>
        ))}</ul>
        {d.gaps.length > 0 && <p className="muted small">Unresolved: {d.gaps.map((g: any) => g.code.replace(/_/g, " ")).join(", ")}.</p>}
      </div>
    )}</Async>
  );
}

function DataSecurity() {
  const docs = useFetch("/ai/documents?limit=100");
  const mem = useFetch("/ai/memory?limit=50");
  const sc = useFetch("/ai/supply-chain");
  const ven = useFetch("/ai/vendors");
  return (
    <>
      <p className="muted">References, versions and digests only. This platform holds no document text, memory text, prompt or model file.</p>
      <h2>Documents an agent may retrieve</h2>
      <Async q={docs} empty="No document is registered.">{(d) => (
        <Table caption="AI documents" rows={d.items} cols={[
          { h: "Document", r: (r: any) => <><code>{r.external_id}</code> <Label v={r.data_label} /></> },
          { h: "Version", r: (r: any) => r.doc_version },
          { h: "Source", r: (r: any) => r.source_ref },
          { h: "Trust", r: (r: any) => <State v={r.trust_label} /> },
          { h: "Classification", r: (r: any) => r.classification ?? "Unknown: not retrievable" },
          { h: "Agents allowed", r: (r: any) => r.allowed_agents.join(", ") || "None" },
          { h: "State", r: (r: any) => <State v={r.status} /> },
        ]} />
      )}</Async>
      <h2>Memory revisions</h2>
      <p className="muted small">A memory write is a proposal until a second person approves it. History is only appended; restoring an earlier revision adds a new one.</p>
      <Async q={mem} empty="No memory revision is on record.">{(d) => (
        <Table caption="Memory revisions" rows={d.items} cols={[
          { h: "Subject / task / key", r: (r: any) => <code>{r.subject_ref} / {r.task_ref} / {r.memory_key}</code> },
          { h: "Revision", r: (r: any) => r.rollback_of ? `${r.revision_no} (restores ${r.rollback_of})` : r.revision_no },
          { h: "Source", r: (r: any) => `${r.source_kind.replace(/_/g, " ")}${r.source_refs.length ? `: ${r.source_refs.join(", ")}` : ""}` },
          { h: "State", r: (r: any) => <State v={r.expired && r.status === "approved" ? "expired" : r.status} /> },
          { h: "Expires", r: (r: any) => when(r.expires_at) },
        ]} />
      )}</Async>
      <h2>AI components</h2>
      <Async q={sc}>{(d) => (
        <div data-testid="ai-components">
          <div className="banner" role="note">{d.note}</div>
          {d.items.length === 0 ? <p className="state">No AI component is on record.</p> : (
            <Table caption="AI components" rows={d.items} cols={[
              { h: "Component", r: (r: any) => <>{r.name} <code>{r.external_id}</code></> },
              { h: "Kind", r: (r: any) => r.kind.replace(/_/g, " ") },
              { h: "Version", r: (r: any) => r.comp_version },
              { h: "Digest (as stated)", r: (r: any) => r.digest_sha256 ? <code title={r.digest_sha256}>{short(r.digest_sha256, 12)}</code> : "Not stated" },
              { h: "Approval", r: (r: any) => r.approval_matches_digest ? "Approved for this digest" : r.approval_state === "approved" ? "Approved for another digest" : r.approval_state },
              { h: "Open points", r: (r: any) => r.flags.map((f: string) => f.replace(/_/g, " ")).join(", ") || "None" },
              { h: "Used by", r: (r: any) => r.affected_agents.join(", ") || "—" },
            ]} />
          )}
        </div>
      )}</Async>
      <h2>Providers: approved against reported</h2>
      <Async q={ven}>{(d) => (
        <div data-testid="ai-vendors">
          <div className="banner warn" role="note">{d.note}</div>
          {d.complete === null && <div className="banner warn" role="note">This tenant has more records than this comparison reads
            ({d.read_limits.agents} agents, {d.read_limits.reported_pairs} reported agent and provider pairs). The lists below are of what was read and are not complete.</div>}
          <KV items={[
            ["Approved deployments", d.approved_deployments.map((a: any) => `${a.external_id} (${a.model_provider ?? "no provider registered"})`).join(", ") + more(d, "approved_deployments") || "None"],
            ["Reported and matching", d.observed_matching.map((o: any) => `${o.agent_ref}: ${o.provider}, ${o.events} event(s)`).join("; ") + more(d, "observed_matching") || "None reported"],
            ["Reported and not matching", d.suspected.map((o: any) => `${o.agent_ref}: ${o.provider} (${o.match.replace(/_/g, " ")})`).join("; ") + more(d, "suspected") || "None reported"],
            ["Approved but not reported on", d.missing_coverage.map((m: any) => m.agent_ref).join(", ") + more(d, "missing_coverage") || "None"],
          ]} />
        </div>
      )}</Async>
    </>
  );
}

const SCENARIOS: [string, string, string][] = [
  ["paused_agent", "An agent is paused", "agents"], ["revoked_delegation", "A delegation is revoked", "delegations"],
  ["identity_unavailable", "An identity is unavailable", "identities"], ["destination_unavailable", "A destination is unavailable", "destinations"],
  ["tool_unavailable", "A tool is unavailable", "tools"], ["agent_tool_unavailable", "A tool is unavailable to one agent", "tools"],
];
const TASK_STATE: Record<string, string> = { met: "Still met", degraded: "Met with less", unmet: "No usable delegation", unmet_in_baseline: "Already unmet before" };

/** What-if on the declared inventory, and the snapshots a person chose to keep. Nothing here pauses or revokes anything. */
function WhatIf({ me, part }: { me: Me; part: "twin" | "graph" }) {
  const dep = useFetch("/ai/dependencies");
  const snaps = useFetch("/ai/snapshots?limit=50");
  const act = useAction();
  const [kind, setKind] = useState("paused_agent");
  const [ref, setRef] = useState("");
  const [forAgent, setForAgent] = useState("");
  const [snap, setSnap] = useState("");
  const [label, setLabel] = useState("");
  const [out, setOut] = useState<any>(null);
  const [cmp, setCmp] = useState<any>(null);
  const can = me.user.role === "analyst" || me.user.role === "tenant_admin";
  const group = SCENARIOS.find(([k]) => k === kind)![2];
  const run = () => act.run(async () => {
    setOut(await api("/ai/simulations", { method: "POST", body: { scenario: { kind, ref, ...(kind === "agent_tool_unavailable" ? { agent_ref: forAgent } : {}) }, ...(snap ? { snapshot_id: snap } : {}) } }));
    return "Recorded. Nothing was paused, revoked or changed.";
  });
  const keep = () => act.run(async () => {
    await api("/ai/snapshots", { method: "POST", body: { label } });
    setLabel(""); snaps.reload();
    return "Snapshot kept.";
  });
  const compare = (items: any[]) => act.run(async () => {
    setCmp(await api(`/ai/snapshots/compare?a=${items[1].id}&b=${items[0].id}`));
  });
  return (
    <>
      {part === "twin" && <p className="muted">A what-if takes one record away from the declared inventory and shows which recorded tasks would have no usable delegation left.
        It is not a prediction and nothing is measured. Reachability, recovery time and the effect on a business service are not known here.</p>}
      {act.status}
      {part === "twin" && <Async q={dep}>{(d) => (
        <section className="card">
          <h3>Scenario</h3>
          <div className="row">
            <label>What happens <select data-testid="whatif-kind" value={kind} onChange={(e) => { setKind(e.target.value); setRef(""); }}>
              {SCENARIOS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></label>
            <label>Which one <select data-testid="whatif-ref" value={ref} onChange={(e) => setRef(e.target.value)}>
              <option value="">Choose…</option>
              {(d.content?.[group] ?? []).map((r: any) => <option key={r.ref} value={r.ref}>{r.ref}</option>)}</select></label>
            {kind === "agent_tool_unavailable" && <label>For which agent <select data-testid="whatif-agent" value={forAgent} onChange={(e) => setForAgent(e.target.value)}>
              <option value="">Choose…</option>
              {(d.content?.agents ?? []).map((r: any) => <option key={r.ref} value={r.ref}>{r.ref}</option>)}</select></label>}
            <label>On <select data-testid="whatif-snapshot" value={snap} onChange={(e) => setSnap(e.target.value)}>
              <option value="">the inventory as it is now</option>
              {(snaps.data?.items ?? []).map((s: any) => <option key={s.id} value={s.id}>snapshot “{s.label}” ({when(s.taken_at)})</option>)}</select></label>
            <button className="primary" data-testid="whatif-run" disabled={!can || !ref || (kind === "agent_tool_unavailable" && !forAgent) || act.busy} onClick={run}>Run what-if</button>
          </div>
          {!can && <p className="muted small">Running a what-if needs the analyst role.</p>}
        </section>
      )}</Async>}
      {part === "twin" && out && (
        <section className="card" data-testid="whatif-result">
          <h3>Result <span className="tag">what-if, not a prediction</span></h3>
          <KV items={[
            ["Usable delegations", `${out.baseline.usable_delegations} before, ${out.scenario_result.usable_delegations} after (of ${out.baseline.delegations})`],
            ["Tasks", `${out.scenario_result.tasks.unmet} with no usable delegation, ${out.scenario_result.tasks.degraded} met with less, ${out.scenario_result.tasks.met} unchanged`],
            ...(out.agent_delegations_that_name_the_tool ? [["What the agent itself loses", out.agent_delegations_that_name_the_tool.length
              ? `Tool ${out.scenario.ref} under its usable delegations ${out.agent_delegations_that_name_the_tool.join(", ")}. A task counts as "met with less" only when no other agent's delegation still names the tool.`
              : `None of ${out.scenario.agent_ref}'s usable delegations names tool ${out.scenario.ref}.`] as [string, string]] : []),
            ["Estimated recovery", "Unknown: no recovery time is recorded"],
            ["Services on assets hosting affected agents", `${out.services_supported_by_assets_hosting_affected_agents.count} (${out.services_supported_by_assets_hosting_affected_agents.services.join(", ") || "none"}); effect on them unknown`],
            ["Input", `${out.snapshot_version}, digest ${short(out.snapshot_digest)}; model ${out.model_version}; no random draws`],
          ]} />
          <Table caption="Recorded tasks" rows={out.tasks} cols={[
            { h: "Task", r: (t: any) => t.task },
            { h: "After", r: (t: any) => <span data-testid={`whatif-task-${t.state}`}>{TASK_STATE[t.state] ?? t.state}</span> },
            { h: "Usable delegations", r: (t: any) => `${t.usable_before} → ${t.usable_after}` },
            { h: "Lost", r: (t: any) => [...t.lost_delegations, ...t.lost_tools.map((x: string) => `tool ${x}`), ...t.lost_destinations.map((x: string) => `destination ${x}`)].join(", ") || "—" },
          ]} />
          <h4>Not known</h4>
          <ul className="small">{out.unknowns.map((u: string, i: number) => <li key={i}>{u}</li>)}</ul>
        </section>
      )}
      {part === "graph" && <section className="card">
        <h3>Kept snapshots</h3>
        <p className="muted small">A snapshot is kept only when someone asks. Without one, an earlier state cannot be shown: inventory records are updated in place.</p>
        {can && <div className="row">
          <label>Label <input data-testid="snapshot-label" value={label} onChange={(e) => setLabel(e.target.value)} maxLength={100} /></label>
          <button data-testid="snapshot-keep" disabled={!label.trim() || act.busy} onClick={keep}>Keep a snapshot of the inventory now</button>
        </div>}
        <Async q={snaps} empty="No snapshot has been kept.">{(d) => (
          <>
            <Table caption="Snapshots" rows={d.items} cols={[
              { h: "Label", r: (s: any) => s.label }, { h: "Taken", r: (s: any) => when(s.taken_at) },
              { h: "Agents / delegations / tools", r: (s: any) => `${s.counts.agents} / ${s.counts.delegations} / ${s.counts.tools}` },
              { h: "Digest", r: (s: any) => <code>{short(s.digest)}</code> },
            ]} />
            {d.items.length >= 2 && <button data-testid="snapshot-compare" disabled={act.busy} onClick={() => compare(d.items)}>Compare the two newest</button>}
          </>
        )}</Async>
        {cmp && (
          <div data-testid="snapshot-diff">
            <p>“{cmp.a.label}” → “{cmp.b.label}”: {cmp.identical ? "identical." : "they differ."} <span className="muted small">{cmp.note}</span></p>
            {!cmp.identical && <ul className="small">{Object.entries(cmp.differences).flatMap(([k, v]: [string, any]) => [
              ...v.added.map((r: string) => <li key={`${k}+${r}`}>{k}: {r} added</li>),
              ...v.removed.map((r: string) => <li key={`${k}-${r}`}>{k}: {r} removed</li>),
              ...v.changed.map((c: any) => <li key={`${k}~${c.ref}`}>{k}: {c.ref} changed ({c.fields.join(", ")})</li>),
            ])}</ul>}
          </div>
        )}
      </section>}
    </>
  );
}

/** Browse the identifiers of one framework. Names only: no description is loaded, and nothing here says an item was observed. */
function FrameworkItems({ frameworks }: { frameworks: any[] }) {
  const withItems = frameworks.filter((f) => f.items.length > 0);
  const [fid, setFid] = useState<string>(withItems[0]?.id ?? "");
  const [text, setText] = useState("");
  const f = withItems.find((x) => x.id === fid);
  if (!f) return null;
  const names: Record<string, string> = Object.fromEntries(f.items.map((i: any) => [i.id, i.title]));
  const needle = text.trim().toLowerCase();
  const shown = f.items.filter((i: any) => !needle || `${i.id} ${i.title}`.toLowerCase().includes(needle));
  const hasKinds = f.items.some((i: any) => i.kind);
  return (
    <div data-testid="framework-items">
      <h3>Identifiers</h3>
      <div className="filters">
        <label>Framework<select value={fid} onChange={(e) => { setFid(e.target.value); setText(""); }}>
          {withItems.map((x) => <option key={x.id} value={x.id}>{x.title}{x.version ? ` ${x.version}` : ""} ({x.items.length})</option>)}</select></label>
        <label>Identifier or name contains<input value={text} onChange={(e) => setText(e.target.value)} /></label>
        <span className="small muted" role="status">{shown.length} of {f.items.length} shown. Identifiers and names only, {f.read_on ? `read on ${f.read_on}` : "from the stored version in use"}.</span>
      </div>
      {shown.length === 0 ? <p className="muted">No identifier or name of this framework contains that text.</p> : <Table caption={`Identifiers of ${f.title}`} rows={shown} cols={[
        { h: "Identifier", r: (i: any) => <code>{i.id}</code> }, { h: "Name", r: (i: any) => i.title },
        ...(hasKinds ? [{ h: "Kind", r: (i: any) => i.kind ?? "tactic" },
          { h: "Tactic", r: (i: any) => (i.tactics ?? []).map((t: string) => names[t] ?? t).join(", ") || (i.specializes ? `as ${i.specializes}` : "—") }] : []),
      ]} />}
    </div>
  );
}

/** Stored versions of the ATLAS identifier list: which is in use, the history of that choice, and a comparison of two. */
function AtlasVersions() {
  const q = useFetch("/ai/frameworks/versions");
  const [pair, setPair] = useState<[string, string]>(["", ""]);
  const cmp = useFetch(pair[0] && pair[1] && pair[0] !== pair[1] ? `/ai/frameworks/versions/compare?base=${pair[0]}&other=${pair[1]}` : null);
  const names = (xs: any[]) => xs.length ? xs.slice(0, 12).map((x) => `${x.id} ${x.name ?? `${x.from} → ${x.to}`}`).join("; ") + (xs.length > 12 ? `; and ${xs.length - 12} more` : "") : "none";
  return (
    <div data-testid="atlas-versions">
      <h4>Versions of the ATLAS list</h4>
      <Async q={q}>{(d) => (<>
        <p className="muted small">{d.note}</p>
        <p data-testid="atlas-in-use">{d.in_use ? <>In use: stored version <strong>{d.in_use.version}</strong> (file {d.in_use.source_sha256.slice(0, 12)}…), since {when(d.in_use.activated_at)}, chosen by {d.in_use.activated_by}: {d.in_use.activation_reason}</>
          : <>In use: the bundled list, version <strong>{d.bundled_version}</strong>. No stored version has been put in use.</>}</p>
        {d.items.length === 0 ? <p className="muted">No version has been stored. An operator stores one from a local copy of the publisher's file with scripts/framework_import.py; nothing is fetched.</p> : <>
          <Table caption="Stored versions" rows={d.items} cols={[
            { h: "Version", r: (v: any) => <>{v.version}{v.in_use && <span className="tag">in use</span>}</> },
            { h: "State", r: (v: any) => v.state === "available" ? "Available" : <>Quarantined<div className="muted small">{v.problems.slice(0, 3).join("; ")}{v.problems.length > 3 ? `; and ${v.problems.length - 3} more` : ""}</div></> },
            { h: "Records", r: (v: any) => Object.entries(v.counts).map(([k, n]) => `${n} ${k}`).join(", ") },
            { h: "File digest", r: (v: any) => <code>{v.source_sha256.slice(0, 16)}…</code> },
            { h: "Stored", r: (v: any) => `${when(v.imported_at)} by ${v.imported_by}` },
          ]} />
          {d.items.length > 1 && <p className="row">
            <label>Compare{" "}<select aria-label="Base version" value={pair[0]} onChange={(e) => setPair([e.target.value, pair[1]])}><option value="">base</option>{d.items.map((v: any) => <option key={v.id} value={v.id}>{v.version} ({v.source_sha256.slice(0, 8)})</option>)}</select></label>
            <label>with{" "}<select aria-label="Other version" value={pair[1]} onChange={(e) => setPair([pair[0], e.target.value])}><option value="">other</option>{d.items.map((v: any) => <option key={v.id} value={v.id}>{v.version} ({v.source_sha256.slice(0, 8)})</option>)}</select></label></p>}
          {cmp.data && <Async q={cmp}>{(c) => <KV items={[["Added", names(c.added)], ["Removed", names(c.removed)], ["Renamed", names(c.renamed)],
            ["Relations changed", String(c.relations_changed.length)], ["Unchanged", String(c.unchanged)],
            ["Rule links affected", c.links_affected.length ? c.links_affected.map((l: any) => `${l.item} (rules ${l.rules.join(", ")}): ${l.effect}`).join("; ") : "none"],
            ["Note", c.note]]} />}</Async>}
          {d.activations.length > 0 && <Table caption="History of the version in use" rows={d.activations.map((a: any) => ({ ...a, id: a.seq }))} cols={[
            { h: "When", r: (a: any) => when(a.activated_at) }, { h: "Version", r: (a: any) => a.version }, { h: "By", r: (a: any) => a.activated_by }, { h: "Reason", r: (a: any) => a.reason }]} />}
        </>}
      </>)}</Async>
    </div>
  );
}

/** Specialists, framework references, sector profiles and integration contracts. Lists what exists and says what does not. */
function Reference({ me, part }: { me: Me; part: string }) {
  const sp = useFetch(part === "specialists" ? "/ai/specialists" : null);
  const fw = useFetch(part === "intel" ? "/ai/frameworks" : null);
  const sec = useFetch(part === "sectors" ? "/ai/sectors" : null);
  const integ = useFetch(part === "contracts" ? "/ai/integrations" : null);
  const canReview = me.user.role === "approver" || me.user.role === "tenant_admin";
  const [why, setWhy] = useState("");
  const review = (l: any, decision: string) => act.run(async () => {
    await api("/ai/frameworks/links/review", { method: "POST", body: { rule: l.rule, framework: l.framework, item: l.item, decision, reason: why } });
    setWhy(""); fw.reload();
    return "Review recorded. It is your opinion that the link is apt; it is not evidence and changes no rule.";
  });
  const act = useAction();
  const [out, setOut] = useState<any>(null);
  const can = me.user.role === "analyst" || me.user.role === "tenant_admin";
  const run = (id: string) => act.run(async () => { setOut(await api(`/ai/specialists/${id}/run`, { method: "POST", body: {} })); });
  const noInput = (s: any) => Object.keys(s.inputs).length === 0 || Object.values(s.inputs).every((f: any) => "default" in f);
  return (
    <>
      {act.status}
      {part === "specialists" && <section className="card">
        <h3>Specialists</h3>
        <Async q={sp}>{(d) => (
          <>
            <ul className="muted small">{d.rules.map((r: string, i: number) => <li key={i}>{r}</li>)}</ul>
            <Table caption="Specialist functions" rows={d.items} cols={[
              { h: "Specialist", r: (s: any) => <><strong>{s.title}</strong><div className="muted small">{s.role}</div></> , w: "34%" },
              { h: "State", r: (s: any) => s.available ? <span data-testid={`specialist-${s.id}`}>Available</span>
                : <span data-testid={`specialist-${s.id}`}>Not available<div className="muted small">{s.unavailable_reason}</div></span>, w: "30%" },
              { h: "Rests on", r: (s: any) => <span className="small">{s.evidence}</span> },
              { h: "", r: (s: any) => s.available && can && noInput(s) ? <button disabled={act.busy} data-testid={`run-${s.id}`} onClick={() => run(s.id)}>Run</button> : null },
            ]} />
          </>
        )}</Async>
        {out && (
          <div data-testid="specialist-result">
            <h4>{out.specialist}: {out.status} <span className="tag">suggestion, not verified</span></h4>
            <p className="muted small">{out.kind_of_result}. {out.elapsed_ms} ms of a {out.budget_ms} ms budget. Rests on: {out.evidence}.</p>
            <pre className="small" style={{ maxHeight: 280, overflow: "auto" }}>{JSON.stringify(out.result, null, 1)}</pre>
          </div>
        )}
      </section>}
      {part === "intel" && <section className="card">
        <h3>Framework references</h3>
        <Async q={fw}>{(d) => (
          <>
            <p className="muted" data-testid="frameworks-note">{d.note} Reviewed by a person: {d.reviewed_links} of {d.links.length}. Verified with evidence: {d.verified_links}.</p>
            <Table caption="Frameworks" rows={d.frameworks} cols={[
              { h: "Framework", r: (f: any) => <a href={f.source_url} target="_blank" rel="noreferrer">{f.title}{f.version ? ` ${f.version}` : ""}</a> },
              { h: "Identifiers", r: (f: any) => f.identifiers === "read_from_publisher_page" ? `${f.items.length} read from the publisher's page on ${f.read_on}`
                : f.identifiers === "stored_version" ? `${f.items.length} and ${f.mitigations.length} mitigations, from a stored version in use since ${when(f.list_source.in_use_since)}`
                : f.identifiers === "loaded_elsewhere" ? "Loaded as reference data" : "Not loaded" },
              { h: "Gaps", r: (f: any) => <span className="small">{f.gaps}</span>, w: "45%" },
            ]} />
            <FrameworkItems frameworks={d.frameworks} />
            <AtlasVersions />
            <Table caption="Proposed links from AI rules" rows={d.links} cols={[
              { h: "Rule", r: (l: any) => l.rule }, { h: "Item", r: (l: any) => `${l.item} ${l.item_title}` },
              { h: "Why the maintainers relate them", r: (l: any) => <span className="small">{l.rationale}</span>, w: "45%" },
              { h: "Status", r: (l: any) => <span data-testid={`link-${l.rule}-${l.item}`}>{l.status === "proposed" ? "Proposed, not reviewed" : l.status === "not_in_version_in_use" ? "Identifier is not in the ATLAS version in use" : l.status === "accepted_by_reviewer" ? "Accepted by a reviewer" : "Rejected by a reviewer"}
                {l.reviewed_at && <div className="muted small">{when(l.reviewed_at)}: {l.review_reason}</div>}
                {l.earlier_review && <div className="muted small">An earlier review ({l.earlier_review.decision}) was for catalog {l.earlier_review.catalog_version}.</div>}</span> },
              { h: "", r: (l: any) => canReview ? <span className="row">
                <button disabled={act.busy || why.trim().length < 10} onClick={() => review(l, "accepted")} aria-label={`Accept the link ${l.rule} to ${l.item}`}>Accept</button>
                <button disabled={act.busy || why.trim().length < 10} onClick={() => review(l, "rejected")} aria-label={`Reject the link ${l.rule} to ${l.item}`}>Reject</button></span> : null },
            ]} />
            {canReview ? <label>Reason for your review (at least 10 characters; applies to the next Accept or Reject)
              <input data-testid="link-reason" value={why} onChange={(e) => setWhy(e.target.value)} maxLength={500} /></label>
              : <p className="muted small">Reviewing a link needs the approver role.</p>}
          </>
        )}</Async>
      </section>}
      {part === "sectors" && <section className="card">
        <h3>Sector profiles</h3>
        <Async q={sec}>{(d) => (
          <>
            <p className="muted">{d.note}</p>
            <Table caption="Sector profiles" rows={d.items} cols={[
              { h: "Sector", r: (p: any) => <>{p.name}{p.also_called && <div className="muted small">also called {p.also_called}</div>}</> },
              { h: "Synthetic exercise", r: (p: any) => p.exercise },
              { h: "State", r: (p: any) => <span data-testid={`sector-${p.id}`}>{p.status === "exercised" ? "Exercised by a test" : "Template, not tested"}</span> },
              { h: "Safety constraints", r: (p: any) => <span className="small">{p.safety_constraints.join(" ")}</span>, w: "34%" },
            ]} />
          </>
        )}</Async>
      </section>}
      {part === "contracts" && <section className="card">
        <h3>Integration contracts</h3>
        <Async q={integ}>{(d) => (
          <>
            <p className="muted" data-testid="integrations-state">{d.enabled ? "On: a local document can be checked against a contract." : "Off (the default)."} {d.note}</p>
            <Table caption="Contracts" rows={[...d.contracts, ...d.exports]} cols={[
              { h: "System", r: (c: any) => c.system }, { h: "Contract", r: (c: any) => <code>{c.id} {c.version}</code> },
              { h: "Direction", r: (c: any) => c.direction }, { h: "Status", r: (c: any) => c.status },
              { h: "Not known yet", r: (c: any) => <span className="small">{c.missing_information.join("; ")}</span>, w: "34%" },
            ]} />
          </>
        )}</Async>
      </section>}
    </>
  );
}
