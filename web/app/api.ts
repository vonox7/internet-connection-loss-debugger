import type { RunListEntry, RunMeta, Series } from "../schema/api.ts";

async function get<T>(url: string, signal?: AbortSignal): Promise<T> {
  const res = await fetch(url, { signal });
  if (!res.ok) {
    const body = (await res.json().catch(() => null)) as { error?: string } | null;
    throw new Error(body?.error ?? `${res.status} ${res.statusText}`);
  }
  return (await res.json()) as T;
}

export const api = {
  runs: (signal?: AbortSignal) => get<RunListEntry[]>("/api/runs", signal),
  meta: (id: string, signal?: AbortSignal) => get<RunMeta>(`/api/runs/${id}/meta`, signal),
  series: (id: string, q: { from?: number; to?: number; bins: number }, signal?: AbortSignal) => {
    const p = new URLSearchParams({ bins: String(Math.round(q.bins)) });
    if (q.from !== undefined) p.set("from", String(q.from));
    if (q.to !== undefined) p.set("to", String(q.to));
    return get<Series>(`/api/runs/${id}/series?${p}`, signal);
  },
};
