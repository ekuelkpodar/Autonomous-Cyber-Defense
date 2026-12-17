import type { ReactNode } from "react";
import type { Me } from "./App";
import { Page } from "./ui";

type P = { me: Me; arg?: string };
const L = ({ to, children }: { to: string; children: ReactNode }) => <a href={`#/${to}`}>{children}</a>;

const STEPS: { title: string; text: string; links: [string, string][] }[] = [
  { title: "Bring in your records", text: "Upload an inventory, a software bill of materials, events or an exported sensor file. Anything that cannot be read is kept aside with the reason, never dropped silently.",
    links: [["imports", "Imports"], ["connectors", "Connectors"]] },
  { title: "See what needs attention", text: "The overview counts what is on file. Alerts are raised by fixed, documented rules, and the exposure queue lists software that matches a known advisory.",
    links: [["overview", "Overview"], ["alerts", "Alert triage"], ["findings", "Exposure queue"]] },
  { title: "Investigate", text: "Group alerts into an incident, follow an asset to the services that rely on it, search events, or ask a question that is answered only from cited records.",
    links: [["incidents", "Incidents"], ["graph", "Graph explorer"], ["network", "Dependency network"], ["events", "Event search"], ["ask", "Ask your records"]] },
  { title: "Decide", text: "Compare priorities and run a what-if on an outage. Draft a response plan: policy checks it, it is simulated, and a second person approves it. Nothing is carried out.",
    links: [["risk", "Risk and simulation"], ["plans", "Plans and approval"]] },
  { title: "Show your evidence", text: "Link evidence to controls and obligations, export a signed bundle, and check the audit log, where every decision is chained to the one before it.",
    links: [["compliance", "Controls and obligations"], ["evidence", "Evidence"], ["audit", "Audit"]] },
];

export function Guide({ me }: P) {
  return (
    <Page title="Start here" sub="What this console is for, how the work flows through it, and how to read what it shows.">
      <div className="card hero">
        <h2>One place to see what you have, what is wrong with it, and what you could do about it</h2>
        <p>ACIP reads the records you give it (inventory, software, events), points out what matches a known problem,
          and helps you investigate and plan a response. Every figure links back to the records it came from.</p>
        <p className="pills">
          <span className="pill">Defensive only</span>
          <span className="pill">Read-only: it changes no outside system</span>
          <span className="pill">Plans are simulations</span>
          <span className="pill">Each tenant sees only its own data</span>
        </p>
        <p className="muted">You are signed in to <strong>{me.tenant.name}</strong> as <strong>{me.user.role}</strong>.</p>
      </div>

      <h2>How the work flows</h2>
      <ol className="steps">
        {STEPS.map((s, i) => (
          <li className="card step" key={s.title}>
            <span className="stepn" aria-hidden="true">{i + 1}</span>
            <h3>{s.title}</h3>
            <p>{s.text}</p>
            <p className="steplinks">{s.links.map(([to, label]) => <L key={to} to={to}>{label}</L>)}</p>
          </li>
        ))}
      </ol>

      <div className="cards two">
        <div className="card">
          <h2>How to read what you see</h2>
          <dl className="legend">
            <div><dt><span className="tag l-synthetic">synthetic</span></dt><dd>Made-up demonstration data. It is never presented as real.</dd></div>
            <div><dt><span className="tag l-public">public</span></dt><dd>Published reference data, such as advisory lists. The bundled copies are subsets.</dd></div>
            <div><dt><span className="tag l-inferred">inferred</span></dt><dd>Worked out by a rule, not observed directly. The rule is always named.</dd></div>
            <div><dt><span className="tag st-candidate">candidate</span></dt><dd>A possible match that could not be confirmed, kept for a person to judge.</dd></div>
            <div><dt><span className="tag st-not_reviewed">not reviewed</span></dt><dd>Nobody has checked this yet. It is not a pass.</dd></div>
            <div><dt>“resembles”</dt><dd>A rule author's comparison with a known technique, not proof that it happened.</dd></div>
          </dl>
        </div>
        <div className="card">
          <h2>What this console will not do</h2>
          <ul className="plain">
            <li>Change, block or isolate anything outside itself. There is no connector that can write.</li>
            <li>Carry out a plan. A plan ends at “approved”; acting on it is your decision, outside this tool.</li>
            <li>Let the author of a plan, a piece of evidence or a rule change approve their own work.</li>
            <li>Certify compliance. A control status describes the evidence on file and nothing more.</li>
            <li>Call a simulation a prediction, or a measure a risk score.</li>
          </ul>
          <p className="muted">Everything here has been tested with synthetic data only. See the <L to="capabilities">capability registry</L> for the real status of each area.</p>
        </div>
      </div>
    </Page>
  );
}
