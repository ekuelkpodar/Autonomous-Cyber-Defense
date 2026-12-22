import { ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { ApiErr, api } from "./api";

/** Session-persisted state: filters survive navigation within the browser session. */
export function useSession<T>(key: string, init: T): [T, (v: T) => void] {
  const [v, setV] = useState<T>(() => {
    try { const s = sessionStorage.getItem(`acip.f.${key}`); return s ? JSON.parse(s) : init; } catch { return init; }
  });
  const set = useCallback((n: T) => { setV(n); sessionStorage.setItem(`acip.f.${key}`, JSON.stringify(n)); }, [key]);
  return [v, set];
}

export function useFetch<T = any>(path: string | null, deps: unknown[] = []) {
  const [state, setState] = useState<{ data?: T; error?: ApiErr; loading: boolean; at?: Date; of?: string }>({ loading: !!path });
  const seq = useRef(0);
  const load = useCallback(() => {
    if (!path) return;
    const n = ++seq.current;
    // Rows are kept only for a reload of the same request. Under another filter or another record they would be
    // shown as the answer to a question they do not answer.
    setState((s) => (s.of === path ? { ...s, loading: true } : { loading: true, of: path }));
    api<T>(path).then(
      (data) => n === seq.current && setState({ data, loading: false, at: new Date(), of: path }),
      (error) => n === seq.current && setState((s) => ({ data: s.data, error, loading: false, at: s.at, of: path })),
    );
  }, [path]);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(load, [load, ...deps]);
  return state.of === path || !path ? { ...state, reload: load } : { loading: true, reload: load } as typeof state & { reload: () => void };
}

export function Async({ q, children, empty, paged }: { q: ReturnType<typeof useFetch<any>>; children: (data: any) => ReactNode; empty?: string; paged?: boolean }) {
  if (q.error && !q.data) return <ErrorBox error={q.error} retry={q.reload} />;
  if (!q.data) return <p className="state" role="status">Loading…</p>;
  const items = q.data.items;
  return (
    <>
      {q.error && <div className="banner warn" role="alert">Showing data loaded at {q.at?.toLocaleTimeString()}; refresh failed: {q.error.message} <button onClick={q.reload}>Retry</button></div>}
      {Array.isArray(items) && items.length === 0 && empty
        ? <p className="state">{q.data.search?.complete === false ? "No match among the records searched so far." : empty}</p> : children(q.data)}
      {/* A view without its own paging control still says when the list it shows is only the first part. */}
      {!paged && Array.isArray(items) && items.length > 0 && (q.data.next_cursor || q.data.next_before_seq) &&
        <p className="muted small" role="status" data-testid="more-exist">Only the newest {items.length} are shown here; more exist.</p>}
    </>
  );
}

export function ErrorBox({ error, retry }: { error: ApiErr | Error; retry?: () => void }) {
  const e = error as ApiErr;
  return (
    <div className="banner error" role="alert">
      <strong>{e.status === 403 ? "Not permitted for your role." : e.status === 0 ? "Service unavailable." : "Something went wrong."}</strong>{" "}
      {e.message} {e.requestId && <span className="muted">Request {e.requestId}</span>} {retry && <button onClick={retry}>Retry</button>}
    </div>
  );
}

const LABEL_HELP: Record<string, string> = {
  synthetic: "Synthetic fixture data. Not real.", imported: "Imported by this tenant.",
  public: "Public reference data.", inferred: "Derived by a rule or matcher; not directly observed.",
  observed: "Observed telemetry.", recorded: "Recorded user or system action.", tenant: "Tenant data.",
};
export const Label = ({ v }: { v?: string | null }) => (v ? <span className={`tag l-${v}`} title={LABEL_HELP[v] ?? v}>{v}</span> : null);
export const Sev = ({ v }: { v?: string | null }) => (v ? <span className={`tag s-${v}`}>{v}</span> : null);
export const State = ({ v }: { v?: string | null }) => (v ? <span className={`tag st st-${String(v).toLowerCase()}`}>{String(v).replace(/_/g, " ")}</span> : null);
export const when = (v?: string | null) => (v ? new Date(v).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "—");
export const short = (v?: string | null, n = 8) => (v ? String(v).slice(0, n) : "—");
export const num = (v: unknown, d = 1) => (v === null || v === undefined ? "—" : Number(v).toFixed(d));

export type Col<T> = { h: string; r: (row: T) => ReactNode; w?: string };
export function Table<T extends { id?: string }>({ cols, rows, onRow, caption, selected }: { cols: Col<T>[]; rows: T[]; onRow?: (r: T) => void; caption: string; selected?: string | null }) {
  return (
    <div className="tablewrap" role="region" aria-label={caption} tabIndex={0}>
      <table>
        <caption className="sr">{caption}</caption>
        <thead><tr>{cols.map((c) => <th key={c.h} scope="col" style={{ width: c.w }}>{c.h}</th>)}</tr></thead>
        <tbody>
          {rows.map((row, i) => (
            <tr key={row.id ?? i} className={(onRow ? "click " : "") + (selected && row.id === selected ? "sel" : "")}
                tabIndex={onRow ? 0 : undefined} onClick={onRow ? () => onRow(row) : undefined}
                onKeyDown={onRow ? (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onRow(row); } } : undefined}>
              {cols.map((c) => <td key={c.h}>{c.r(row)}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function More({ q, onMore }: { q: { data?: any }; onMore: (cursor: string) => void }) {
  const partial = q.data?.search && q.data.search.complete === false;
  return (
    <>
      {partial && <p className="state" role="status">{q.data.search.note}</p>}
      {q.data?.next_cursor ? <button className="more" onClick={() => onMore(q.data.next_cursor)}>{partial ? "Search older records" : "Next page"}</button> : null}
    </>
  );
}

export function Page({ title, sub, actions, children }: { title: string; sub?: ReactNode; actions?: ReactNode; children: ReactNode }) {
  useEffect(() => { document.title = `${title} · ACIP`; }, [title]);
  return (
    <section>
      <header className="pagehead">
        <div><h1>{title}</h1>{sub && <p className="muted">{sub}</p>}</div>
        <div className="actions">{actions}</div>
      </header>
      {children}
    </section>
  );
}

export const KV = ({ items }: { items: [string, ReactNode][] }) => (
  <dl className="kv">{items.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v ?? "—"}</dd></div>)}</dl>
);

export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiErr | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const run = async (fn: () => Promise<string | void>) => {
    setBusy(true); setError(null); setNote(null);
    try { const n = await fn(); if (n) setNote(n); } catch (e) { setError(e as ApiErr); } finally { setBusy(false); }
  };
  const status = (
    <div aria-live="polite">
      {error && <ErrorBox error={error} />}
      {note && <div className="banner ok">{note}</div>}
    </div>
  );
  return { busy, run, status };
}
