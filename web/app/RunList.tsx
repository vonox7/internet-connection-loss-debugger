import { useEffect, useMemo, useState } from "react";
import type { RunListEntry } from "../schema/api.ts";
import { api } from "./api.ts";
import { navigate } from "./router.ts";
import { pct, span, startTime } from "./format.ts";

type Key = "start" | "span" | "connection" | "interval" | "loss" | "state";

const columns: { key: Key; label: string; num?: boolean; title?: string }[] = [
  { key: "start", label: "started" },
  { key: "span", label: "length", num: true },
  { key: "connection", label: "connection" },
  { key: "interval", label: "probes", num: true, title: "one probe round every …" },
  { key: "loss", label: "ISP-side loss", num: true, title: "median loss of the pings after your router / ONT (from the report)" },
  { key: "state", label: "status" },
];

const value = (r: RunListEntry, k: Key): number | string => {
  switch (k) {
    case "start": return r.start;
    case "span": return r.span;
    case "connection": return `${r.linkLabel} · ${r.setup}`;
    case "interval": return r.interval;
    case "loss": return r.ispLossPct ?? -1;
    case "state": return status(r);
  }
};

function status(r: RunListEntry): string {
  if (r.state === "running") return "running";
  if (r.slept) return "stopped by sleep";
  if (r.hasReport) return "report written";
  return "no report (cut off)";
}

export function StateBadge({ state }: { state: RunListEntry["state"] }) {
  const cls = state === "running" ? "running" : state === "finished" ? "finished" : "cut";
  return <span className={`badge ${cls}`}>{state}</span>;
}

export function RunList() {
  const [runs, setRuns] = useState<RunListEntry[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [sort, setSort] = useState<{ key: Key; desc: boolean }>({ key: "start", desc: true });

  useEffect(() => {
    const ac = new AbortController();
    const load = () => api.runs(ac.signal).then(setRuns, (e: Error) => ac.signal.aborted || setError(e.message));
    load();
    // runs appear, grow and finish while this page is open
    const timer = setInterval(load, 5000);
    return () => {
      ac.abort();
      clearInterval(timer);
    };
  }, []);

  const sorted = useMemo(() => {
    if (!runs) return [];
    const out = [...runs].sort((a, b) => {
      const x = value(a, sort.key), y = value(b, sort.key);
      return x < y ? -1 : x > y ? 1 : 0;
    });
    return sort.desc ? out.reverse() : out;
  }, [runs, sort]);

  return (
    <>
      <header className="top">
        <h1>netdiag</h1>
        <span className="crumb">saved runs</span>
      </header>
      <main>
        {error && <div className="note">Can't read the runs: {error}</div>}
        {runs && !runs.length && (
          <p className="muted">No saved runs yet: start one with <code>./netdiag.py run</code>.</p>
        )}
        {runs && runs.length > 0 && (
          <table className="runs">
            <thead>
              <tr>
                {columns.map((c) => (
                  <th
                    key={c.key}
                    className={c.num ? "num" : ""}
                    title={c.title}
                    onClick={() => setSort((s) => ({ key: c.key, desc: s.key === c.key ? !s.desc : c.key !== "connection" }))}
                  >
                    {c.label}
                    {sort.key === c.key ? (sort.desc ? " ↓" : " ↑") : ""}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {sorted.map((r) => (
                <tr key={r.id} onClick={() => navigate(`/runs/${r.id}`)}>
                  <td>
                    <a href={`/runs/${r.id}`} onClick={(e) => e.preventDefault()}>{startTime(r.start)}</a>
                  </td>
                  <td className="num">{span(r.span)}</td>
                  <td>{r.linkLabel} · {r.setup}</td>
                  <td className="num">{(r.interval * 1000).toFixed(0)} ms</td>
                  <td className={`num ${r.ispLossPct !== null && r.ispLossPct >= 0.5 ? "loss" : ""}`}>{pct(r.ispLossPct)}</td>
                  <td>
                    {r.state === "running" ? <StateBadge state="running" /> : <span className={r.hasReport ? "" : "muted"}>{status(r)}</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </main>
    </>
  );
}
