// netdiag web viewer: serves the app and the API over the run folders netdiag.py writes.
// Listens on 127.0.0.1 only: the runs contain IP addresses.

import { resolve } from "node:path";
import index from "../app/index.html";
import { RunStore } from "./store.ts";
import { series } from "../analysis/bins.ts";
import { groups, protocolOf, rounds, silentTargets, loadWindows, targetCounts } from "../analysis/model.ts";
import type { RunDetailsResponse, RunMeta, TargetInfo } from "../schema/api.ts";
import { KNOWN_HOSTS } from "../analysis/summary.ts";
import type { LoadedRun } from "./store.ts";
import { liveResponse } from "./live.ts";
import { Analyzer, type AnalysisResult } from "./analysis.ts";

const LOGS = resolve(process.env.NETDIAG_LOGS ?? resolve(import.meta.dir, "../../netdiag-logs"));
const PORT = Number(process.env.PORT ?? 8417);
const store = new RunStore(LOGS);


const analyzer = new Analyzer();

function silent(r: LoadedRun, a: AnalysisResult | null): Set<string> {
  return a ? new Set(a.summary.targets.filter((t) => t.silent).map((t) => t.name)) : silentTargets(r.data);
}

function meta(r: LoadedRun, a: AnalysisResult | null): RunMeta {
  const d = r.data;
  const n = rounds(d);
  const t = d.t.view();
  const quiet = silent(r, a);
  const s = a?.summary ?? null;
  const counts = targetCounts(d);
  const targets: TargetInfo[] = d.targets.map((x, i) => {
    const protocol = protocolOf(x);
    const host = KNOWN_HOSTS[x.addr];
    return {
      name: x.name,
      title: x.label ?? (host ? `${host} ${protocol === "icmp" ? "ping" : protocol.toUpperCase()}` : x.name),
      addr: x.addr,
      rank: x.rank,
      protocol,
      extra: !!x.extra,
      silent: quiet.has(x.name),
      ...counts[i]!,
      lossPct: counts[i]!.sent ? (100 * counts[i]!.lost) / counts[i]!.sent : 0,
    };
  });
  let events: RunMeta["events"] = null;
  if (a) {
    const loss: Record<string, number> = {};
    let spike = 0;
    for (const e of a.events) {
      if (e.kind === "loss") loss[e.seg] = (loss[e.seg] ?? 0) + 1;
      else if (e.kind === "spike") spike++;
    }
    events = { loss, spike };
  }
  return {
    id: r.id,
    run: d.run,
    state: r.state,
    rounds: n,
    start: n ? t[0]! : d.run.start,
    end: n ? t[n - 1]! : d.run.start,
    targets,
    report: s && {
      live: a!.live,
      rounds: a!.rounds,
      at: a!.at,
      verdict: s.verdict ?? null,
      comparisons: s.comparisons ?? null,
      realtime: s.realtime,
      timers: s.timers ?? null,
      slept: s.slept ?? null,
      misread: s.misread ?? 0,
      targets: s.targets,
    },
    events,
    streams: d.streams,
    loadWindows: loadWindows(d),
    sleep: d.sleep && { asleep: d.sleep.asleep, awake: d.sleep.awake },
    traceroute: d.traceroute,
  };
}

const json = (body: unknown, status = 200) => Response.json(body, { status });
const notFound = () => json({ error: "no such run" }, 404);

const num = (v: string | null): number | undefined => {
  if (v === null || v === "") return undefined;
  const x = Number(v);
  return Number.isFinite(x) ? x : undefined;
};

const server = Bun.serve({
  hostname: "127.0.0.1",
  port: PORT,
  development: process.env.NODE_ENV !== "production" && { hmr: true, console: true },
  routes: {
    "/": index,
    "/runs/*": index,
    "/api/runs": async () => json(await store.list()),
    "/api/runs/:id/meta": async (req) => {
      const r = await store.get(req.params.id);
      return r ? json(meta(r, await analyzer.get(r))) : notFound();
    },
    "/api/runs/:id/details": async (req) => {
      const r = await store.get(req.params.id);
      if (!r) return notFound();
      const a = await analyzer.get(r);
      return json(a && ({ at: a.at, live: a.live, rounds: a.rounds, events: a.events, ...a.details } satisfies RunDetailsResponse));
    },
    "/api/runs/:id/live": (req, server) =>
      liveResponse(req, server, store, req.params.id, { analysis: (r) => analyzer.peek(r), meta, silent }),
    "/api/runs/:id/series": async (req) => {
      const r = await store.get(req.params.id);
      if (!r) return notFound();
      const q = new URL(req.url).searchParams;
      const g = groups(r.data.targets, silent(r, analyzer.peek(r)));
      return json(series(r.data, g, { from: num(q.get("from")), to: num(q.get("to")), bins: num(q.get("bins")) ?? 1000 }));
    },
  },
  error(e) {
    console.error(e);
    return json({ error: String(e instanceof Error ? e.message : e) }, 500);
  },
});

console.log(`netdiag web: ${server.url}  (runs from ${LOGS})`);
