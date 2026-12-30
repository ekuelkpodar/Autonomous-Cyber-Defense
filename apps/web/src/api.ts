export class ApiErr extends Error {
  constructor(public status: number, public code: string, message: string, public requestId?: string, public body?: any) {
    super(message);
  }
}

// Characters that change the order in which text is drawn, or that draw nothing (direction overrides, embeddings and
// isolates; other control characters except tab and line breaks). A stored name or reason can hold them, and a reviewer
// would then read something other than what is stored. The console shows each as its code point instead; the API
// returns the text as stored.
const HIDDEN = /[\u202A-\u202E\u2066-\u2069\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/g;
export const showHidden = (s: string) => s.replace(HIDDEN, c => `[U+${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}]`);
const visible = (_k: string, v: unknown) => (typeof v === "string" ? showHidden(v) : v);

const KEY = "acip.token";
export const getToken = () => sessionStorage.getItem(KEY);
export const setToken = (t: string | null) => (t ? sessionStorage.setItem(KEY, t) : sessionStorage.removeItem(KEY));

export async function api<T = any>(path: string, opts: { method?: string; body?: unknown; raw?: BodyInit; contentType?: string } = {}): Promise<T> {
  const headers: Record<string, string> = {};
  const token = getToken();
  if (token) headers["Authorization"] = `Bearer ${token}`;
  let body: BodyInit | undefined;
  if (opts.raw !== undefined) {
    body = opts.raw;
    headers["Content-Type"] = opts.contentType ?? "application/json";
  } else if (opts.body !== undefined) {
    body = JSON.stringify(opts.body);
    headers["Content-Type"] = "application/json";
  }
  let res: Response;
  try {
    res = await fetch(`/api/v1${path}`, { method: opts.method ?? "GET", headers, body });
  } catch {
    throw new ApiErr(0, "unavailable", "The API is unavailable. Check that the service is running.");
  }
  const text = await res.text();
  let data: any = null;
  try { data = text ? JSON.parse(text, visible) : null; } catch { /* non-JSON body */ }
  if (res.status === 401 && token) {
    setToken(null);
    window.dispatchEvent(new Event("acip:signed-out"));
  }
  // Plan review refusals are 409 with a structured outcome the UI needs to show.
  if (!res.ok && !(res.status === 409 && data?.outcome)) {
    const e = data?.error;
    throw new ApiErr(res.status, e?.code ?? "error", e?.message ?? `Request failed (${res.status})`, e?.request_id, data);
  }
  return data as T;
}

export async function download(path: string, filename: string) {
  const res = await fetch(`/api/v1${path}`, { headers: { Authorization: `Bearer ${getToken()}` } });
  if (!res.ok) throw new ApiErr(res.status, "download_failed", "Download failed.");
  const url = URL.createObjectURL(await res.blob());
  const a = document.createElement("a");
  a.href = url; a.download = filename; a.click();
  URL.revokeObjectURL(url);
}

export const qs = (params: Record<string, unknown>) => {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== "") p.set(k, String(v));
  const s = p.toString();
  return s ? `?${s}` : "";
};
