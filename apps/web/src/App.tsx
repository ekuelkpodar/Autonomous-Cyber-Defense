import { FormEvent, useEffect, useState } from "react";
import { ApiErr, api, getToken, setToken } from "./api";
import { Assets, Events, Findings, Imports, Overview } from "./pages1";
import { Alerts, Evidence, Incidents, Plans } from "./pages2";
import { Audit, Capabilities, Connectors, Graph, Risk, Settings } from "./pages3";
import { Compliance } from "./pages4";
import { Ask, Network, Ontology } from "./pages5";
import { Guide } from "./pages6";
import { AiActivity } from "./pages7";
import { ErrorBox } from "./ui";

export type Me = { user: { id: string; email: string; display_name: string; role: string }; tenant: { slug: string; name: string; emergency_stop: boolean }; environment: string };

type PageC = (p: { me: Me; arg?: string }) => JSX.Element;
const GROUPS: [string, [string, string, PageC][]][] = [
  ["", [["guide", "Start here", Guide]]],
  ["Monitor", [["overview", "Overview", Overview], ["alerts", "Alert triage", Alerts], ["findings", "Exposure queue", Findings],
    ["ai", "AI activity", AiActivity]]],
  ["Investigate", [["incidents", "Incidents", Incidents], ["assets", "Assets", Assets], ["events", "Event search", Events],
    ["graph", "Graph explorer", Graph], ["network", "Dependency network", Network], ["ask", "Ask your records", Ask]]],
  ["Decide", [["risk", "Risk and simulation", Risk], ["plans", "Plans and approval", Plans]]],
  ["Assure", [["compliance", "Controls and obligations", Compliance], ["evidence", "Evidence", Evidence], ["audit", "Audit", Audit]]],
  ["Data", [["imports", "Imports", Imports], ["connectors", "Connectors", Connectors], ["ontology", "Ontology explorer", Ontology]]],
  ["Platform", [["capabilities", "Capability registry", Capabilities], ["settings", "Settings", Settings]]],
];
const NAV = GROUPS.flatMap(([, items]) => items);
const HOME = NAV.find(([k]) => k === "overview")!;

function useHash() {
  const [h, setH] = useState(window.location.hash);
  useEffect(() => { const f = () => setH(window.location.hash); window.addEventListener("hashchange", f); return () => window.removeEventListener("hashchange", f); }, []);
  const [, page = "overview", arg] = h.split("/");
  return { page, arg };
}

export function App() {
  const [me, setMe] = useState<Me | null>(null);
  const [error, setError] = useState<ApiErr | null>(null);
  const [signedIn, setSignedIn] = useState(!!getToken());
  const { page, arg } = useHash();

  useEffect(() => { const f = () => { setSignedIn(false); setMe(null); }; window.addEventListener("acip:signed-out", f); return () => window.removeEventListener("acip:signed-out", f); }, []);
  useEffect(() => { if (signedIn) api<Me>("/auth/me").then(setMe, setError); }, [signedIn]);

  if (!signedIn) return <Login onDone={() => { setError(null); setSignedIn(true); }} />;
  if (error && !me) return <main className="center"><ErrorBox error={error} retry={() => window.location.reload()} /></main>;
  if (!me) return <main className="center"><p role="status">Loading…</p></main>;
  const Current = (NAV.find(([k]) => k === page) ?? HOME)[2];
  return (
    <div className="shell">
      <a className="skip" href="#main">Skip to content</a>
      <nav aria-label="Primary">
        <div className="brand"><Mark />ACIP<span>defensive · read-only</span></div>
        {GROUPS.map(([group, items]) => (
          <div className="navgroup" key={group || "start"}>
            {group && <h2 id={`nav-${group}`}>{group}</h2>}
            <ul aria-labelledby={group ? `nav-${group}` : undefined}>{items.map(([k, label]) => <li key={k}><a href={`#/${k}`} aria-current={k === page ? "page" : undefined}>{label}</a></li>)}</ul>
          </div>
        ))}
      </nav>
      <div className="content">
        <header className="topbar">
          <span><strong>{me.tenant.name}</strong> <span className="muted">({me.tenant.slug})</span></span>
          {me.environment !== "production" && <span className="tag l-synthetic" title="Development identity and local configuration">{me.environment} mode</span>}
          {me.tenant.emergency_stop && <span className="tag s-critical">emergency stop active</span>}
          <span className="spacer" />
          <span>{me.user.email} · <span className="tag">{me.user.role}</span></span>
          <button onClick={() => { setToken(null); setSignedIn(false); setMe(null); }}>Sign out</button>
        </header>
        <main id="main" tabIndex={-1}><Current me={me} arg={arg} key={page + (arg ?? "")} /></main>
      </div>
    </div>
  );
}

const Mark = () => (
  <svg className="mark" viewBox="0 0 24 24" width="20" height="20" aria-hidden="true">
    <path d="M12 2 4 5v6c0 5 3.4 9.3 8 11 4.6-1.700 8-6 8-11V5l-8-3Z" fill="currentColor" opacity=".18" />
    <path d="M12 2 4 5v6c0 5 3.4 9.3 8 11 4.6-1.700 8-6 8-11V5l-8-3Z" fill="none" stroke="currentColor" strokeWidth="1.600" strokeLinejoin="round" />
    <path d="m8.500 12 2.500 2.500 4.500-5" fill="none" stroke="currentColor" strokeWidth="1.800" strokeLinecap="round" strokeLinejoin="round" />
  </svg>
);

const DEMO = ["analyst", "approver", "admin", "auditor", "viewer"];

function Login({ onDone }: { onDone: () => void }) {
  const [tenant, setTenant] = useState("demo-a");
  const [email, setEmail] = useState("analyst@demo-a.example");
  const [error, setError] = useState<ApiErr | null>(null);
  const go = async (t: string, e: string) => {
    setError(null);
    try { const r = await api<{ token: string }>("/auth/dev-login", { method: "POST", body: { tenant: t, email: e } }); setToken(r.token); onDone(); }
    catch (err) { setError(err as ApiErr); }
  };
  const submit = (ev: FormEvent) => { ev.preventDefault(); go(tenant, email); };
  return (
    <main className="center">
      <form className="card login" onSubmit={submit}>
        <h1><Mark /> ACIP console</h1>
        <p className="muted">Development sign-in with seeded identities. No password: this login exists only in local development and is refused in production (OIDC is planned).</p>
        <label>Tenant<input value={tenant} onChange={(e) => setTenant(e.target.value)} autoComplete="organization" required /></label>
        <label>Email<input value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="username" required /></label>
        <button className="primary" type="submit">Sign in</button>
        {error && <ErrorBox error={error.status === 401 ? new ApiErr(401, "x", "Unknown identity. Run `make seed-demo` to create the demo tenants.") : error} />}
        <fieldset>
          <legend>Seeded demo identities</legend>
          {["demo-a", "demo-b"].map((t) => (
            <p key={t}><strong>{t}</strong>{" "}{DEMO.map((r) => <button type="button" key={r} onClick={() => go(t, `${r}@${t}.example`)}>{r}</button>)}</p>
          ))}
        </fieldset>
      </form>
    </main>
  );
}
