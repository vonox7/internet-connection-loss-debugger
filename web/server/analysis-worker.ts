// The analysis runs here, off the server's main thread: a long run takes a second or two,
// and the live updates of other pages shouldn't wait for it. Keeps each run it analyzed in
// memory for a while; a running run's pass over the rounds goes on from where it was.

import { existsSync } from "node:fs";
import { rename, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { rounds } from "../analysis/model.ts";
import { analyze } from "../analysis/summary.ts";
import { Tracker } from "../analysis/tracker.ts";
import { details } from "../analysis/details.ts";
import { LoadedRun } from "./store.ts";
import type { AnalysisRequest, AnalysisResponse, AnalysisResult } from "./analysis.ts";

declare const self: Worker;

const runs = new Map<string, { run: LoadedRun; tracker: Tracker | null; used: number }>();

async function atomicWrite(path: string, text: string): Promise<void> {
  await writeFile(`${path}.tmp`, text);
  await rename(`${path}.tmp`, path);
}

async function run(dir: string): Promise<AnalysisResult | null> {
  let e = runs.get(dir);
  if (!e) runs.set(dir, (e = { run: await LoadedRun.open(dir), tracker: null, used: 0 }));
  e.used = Date.now();
  const r = e.run;
  await r.refresh();
  const d = r.data;
  const n = rounds(d);
  if (n < 2) return null;
  const live = r.state === "running";
  // a running run: the pass over the rounds goes on; once it stopped, one pass over all of
  // them, as `report` does it (the traffic of a round's second is all there by then)
  if (live) e.tracker ??= new Tracker(d);
  else e.tracker = null;
  const a = analyze(d, { tracker: e.tracker ?? undefined, live })!;
  const summary = { ...a.summary, source: "netdiag-web" };
  if (r.state === "cut off" && !existsSync(join(dir, "summary.json"))) {
    // a run that was cut off never got its report: write what `summarize` reads
    await atomicWrite(join(dir, "events.json"), JSON.stringify(a.events, null, 1));
    await atomicWrite(join(dir, "summary.json"), JSON.stringify(summary, null, 1));
  }
  // the local clock's offset: the trends' slots start on the local hour
  const det = details(d, a.tracker, -new Date().getTimezoneOffset(), a.timers, live);
  return { rounds: n, state: r.state, live, at: Date.now(), summary, events: a.events, details: det };
}

self.onmessage = async (msg: MessageEvent<AnalysisRequest>) => {
  const { id, dir } = msg.data;
  let out: AnalysisResponse;
  try {
    out = { id, result: await run(dir) };
  } catch (err) {
    out = { id, error: err instanceof Error ? err.message : String(err) };
  }
  postMessage(out);
  // runs not asked about for 5 minutes leave memory
  for (const [k, v] of runs) if (Date.now() - v.used > 5 * 60_000) runs.delete(k);
};
