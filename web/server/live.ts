// Live updates of one run over Server-Sent Events: every second, what changed. The first
// message is the whole series for the chart; after that only the bins that changed (usually
// the last one or two), unless the bin size changed, which redraws everything.

import type { Server } from "bun";
import { type BinPlan, bins, nextUpdate, plan } from "../analysis/bins.ts";
import { groups, rounds } from "../analysis/model.ts";
import type { LoadedRun, RunStore } from "./store.ts";
import type { AnalysisResult } from "./analysis.ts";

/** What the chart shows: the whole run, the last `follow` seconds, or a fixed range. */
export type View = { bins: number; probes: boolean } & ({ kind: "all" } | { kind: "follow"; seconds: number } | { kind: "range"; from: number; to: number });

export function parseView(q: URLSearchParams): View {
  const bins = Number(q.get("bins")) || 1000;
  const probes = q.get("probes") === "1";
  const follow = Number(q.get("follow"));
  const from = Number(q.get("from")), to = Number(q.get("to"));
  if (follow > 0) return { bins, probes, kind: "follow", seconds: follow };
  if (q.get("from") && q.get("to") && Number.isFinite(from) && Number.isFinite(to)) return { bins, probes, kind: "range", from, to };
  return { bins, probes, kind: "all" };
}

function range(r: LoadedRun, v: View): { from?: number; to?: number } {
  if (v.kind === "range") return { from: v.from, to: v.to };
  if (v.kind === "follow") {
    const n = rounds(r.data);
    const end = n ? r.data.t.view()[n - 1]! : r.data.run.start;
    return { from: end - v.seconds, to: end };
  }
  return {};
}

/** Changes that mean every bin may differ: a stream test's window, the silent targets. */
function shapeKey(r: LoadedRun, silent: Set<string>): string {
  const d = r.data;
  return `${d.windows.length}|${d.pendingStream?.[0] ?? ""}|${[...silent].join(",")}`;
}

/** What the stream needs of the server: the run's meta and silent targets from the analysis
 *  done so far (without waiting for it), and that analysis. */
export interface LiveSource {
  analysis: (r: LoadedRun) => AnalysisResult | null;
  meta: (r: LoadedRun, a: AnalysisResult | null) => unknown;
  silent: (r: LoadedRun, a: AnalysisResult | null) => Set<string>;
}

export function liveResponse(req: Request, server: Server<unknown>, store: RunStore, id: string, src: LiveSource): Response {
  server.timeout(req, 0); // the stream stays open
  const view = parseView(new URL(req.url).searchParams);
  const enc = new TextEncoder();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const stream = new ReadableStream<Uint8Array>({
    async start(ctrl) {
      let last: (BinPlan & { shape: string }) | null = null;
      let lastMeta = "";
      let quietFor = 0;
      const send = (event: string, data: unknown) =>
        ctrl.enqueue(enc.encode(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`));
      const tick = async () => {
        if (req.signal.aborted) return;
        try {
          const r = await store.get(id);
          if (!r) {
            send("error", { error: "no such run" });
            ctrl.close();
            return;
          }
          const d = r.data;
          const a = src.analysis(r);
          const silent = src.silent(r, a);
          const metaKey = `${r.state}|${rounds(d)}|${a?.at}|${d.streams.length}|${d.pendingStream?.[0] ?? ""}`;
          let sent = false;
          if (metaKey !== lastMeta) {
            lastMeta = metaKey;
            send("meta", src.meta(r, a));
            sent = true;
          }
          const g = groups(d.targets, silent);
          const p = { ...plan(d, { ...range(r, view), bins: view.bins }), shape: shapeKey(r, silent) };
          const u = nextUpdate(last, p);
          if (u?.kind === "series") send("series", bins(d, g, p.k, p.b0, p.b1, view.probes));
          else if (u?.kind === "patch") send("patch", { b0: p.b0, series: bins(d, g, p.k, u.from, p.b1, view.probes) });
          if (u) sent = true;
          last = p;
          if (r.state !== "running" && a && !a.live && a.rounds === rounds(d)) {
            // stopped, and analyzed with all its rounds: nothing will change anymore
            send("done", {});
            ctrl.close();
            return;
          }
          quietFor = sent ? 0 : quietFor + 1;
          if (quietFor >= 15) {
            ctrl.enqueue(enc.encode(": still here\n\n"));
            quietFor = 0;
          }
        } catch (e) {
          send("error", { error: String(e instanceof Error ? e.message : e) });
        }
        timer = setTimeout(tick, 1000);
      };
      await tick();
    },
    cancel() {
      clearTimeout(timer);
    },
  });
  req.signal.addEventListener("abort", () => clearTimeout(timer));
  return new Response(stream, {
    headers: { "Content-Type": "text/event-stream", "Cache-Control": "no-cache", Connection: "keep-alive" },
  });
}
