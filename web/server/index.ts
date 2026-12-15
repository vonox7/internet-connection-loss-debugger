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

// The run folders: the argument, else NETDIAG_LOGS, else netdiag-logs where netdiag.py puts
// it: next to the source (bun run dev / start in web/), or in the current folder for the
// compiled executable (which has no source folder: its files are in /$bunfs).
const COMPILED = import.meta.dir.includes("$bunfs");
const LOGS = resolve(
  process.argv[2] ?? process.env.NETDIAG_LOGS ?? (COMPILED ? "netdiag-logs" : resolve(import.meta.dir, "../../netdiag-logs")),
);
const PORT = Number(process.env.PORT ?? 8417);
const store = new RunStore(LOGS);

// Started in the background (netdiag.py run --web), the server quits by itself once no
// browser tab has had it open for NETDIAG_WEB_IDLE seconds: every open page keeps one
// /api/hello connection.
const IDLE_S = Number(process.env.NETDIAG_WEB_IDLE ?? 0);
let pages = 0;
let lastPage = Date.now();
if (IDLE_S > 0) {
  setInterval(() => {
    if (pages === 0 && Date.now() - lastPage > IDLE_S * 1000) {
      console.log(`netdiag web: no page open for ${IDLE_S} s, stopping`);
      process.exit(0);
    }
  }, 5000).unref();
}

function hello(): Response {
  let ping: ReturnType<typeof setInterval>;
  const bye = () => {
    clearInterval(ping);
    pages--;
    lastPage = Date.now();
  };
  pages++;
  const stream = new ReadableStream<Uint8Array>({
    start(c) {
      const enc = new TextEncoder();
      c.enqueue(enc.encode(": hello\n\n"));
      // a comment now and then keeps the connection open (and finds one that is gone)
      ping = setInterval(() => {
        try {
          c.enqueue(enc.encode(": ping\n\n"));
        } catch {}
      }, 20000);
    },
    cancel: bye,
  });
  return new Response(stream, { headers: { "Content-Type": "text/event-stream", "Cache-Control": "no-cache" } });
}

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

function serve(): ReturnType<typeof Bun.serve> {
  try {
    return start();
  } catch (e) {
    if ((e as { code?: string }).code === "EADDRINUSE") {
      console.error(`netdiag web: port ${PORT} is taken (another netdiag web?); PORT=… picks another`);
      process.exit(1);
    }
    throw e;
  }
}

const start = () => Bun.serve({
  hostname: "127.0.0.1",
  port: PORT,
  development: process.env.NODE_ENV !== "production" && { hmr: true, console: true },
  routes: {
    "/": index,
    "/runs/*": index,
    "/api/runs": async () => json(await store.list()),
    // what netdiag.py asks before it starts a server of its own
    "/api/info": () => json({ app: "netdiag-web", logs: LOGS }),
    "/api/hello": (req, server) => {
      server.timeout(req, 0); // no idle timeout for this long-lived stream
      return hello();
    },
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
      return json(series(r.data, g, { from: num(q.get("from")), to: num(q.get("to")), bins: num(q.get("bins")) ?? 1000 }, q.get("probes") === "1"));
    },
  },
  error(e) {
    console.error(e);
    return json({ error: String(e instanceof Error ? e.message : e) }, 500);
  },
});

const server = serve();
console.log(`netdiag web: ${server.url}  (runs from ${LOGS})`);
