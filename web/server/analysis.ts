// The analysis of a run (analysis/summary.ts) as the server uses it: computed in a Worker,
// once for a run that stopped, again at most every 15 s while it runs.

import type { EventJson, SummaryJson } from "../schema/files.ts";
import type { RunState } from "../schema/api.ts";
import { rounds } from "../analysis/model.ts";
import type { LoadedRun } from "./store.ts";
import type { RunDetails } from "../analysis/details.ts";

export interface AnalysisResult {
  rounds: number;
  state: RunState;
  /** the run was still going: results so far */
  live: boolean;
  /** when it was computed (ms) */
  at: number;
  summary: SummaryJson & Record<string, unknown>;
  events: EventJson[];
  details: RunDetails;
}

export type AnalysisRequest = { id: number; dir: string };
export type AnalysisResponse = { id: number; result?: AnalysisResult | null; error?: string };

/** how often a running run is analyzed again */
const LIVE_EVERY_MS = 15_000;

export class Analyzer {
  private worker: Worker | null = null;
  private seq = 0;
  private waiting = new Map<number, { resolve: (r: AnalysisResult | null) => void; reject: (e: Error) => void }>();
  private runs = new Map<string, { last: AnalysisResult | null; running: Promise<AnalysisResult | null> | null; key: string; at: number }>();

  private ask(dir: string): Promise<AnalysisResult | null> {
    if (!this.worker) {
      this.worker = new Worker(new URL("./analysis-worker.ts", import.meta.url).href);
      this.worker.onmessage = (e: MessageEvent<AnalysisResponse>) => {
        const w = this.waiting.get(e.data.id);
        this.waiting.delete(e.data.id);
        if (e.data.error !== undefined) w?.reject(new Error(e.data.error));
        else w?.resolve(e.data.result ?? null);
      };
      this.worker.onerror = (e) => {
        for (const w of this.waiting.values()) w.reject(new Error(e.message));
        this.waiting.clear();
        this.worker = null;
      };
    }
    const id = ++this.seq;
    return new Promise((resolve, reject) => {
      this.waiting.set(id, { resolve, reject });
      this.worker!.postMessage({ id, dir } satisfies AnalysisRequest);
    });
  }

  /** The latest analysis of the run, without waiting: null if there is none yet. Starts a
   *  new one when it's out of date (the run stopped, or a running run's is 15 s old). */
  peek(r: LoadedRun): AnalysisResult | null {
    const e = this.entry(r);
    this.refresh(r, e);
    return e.last;
  }

  /** The analysis, waiting for one if there is none yet or the run stopped since. */
  async get(r: LoadedRun): Promise<AnalysisResult | null> {
    const e = this.entry(r);
    const p = this.refresh(r, e);
    if (p && (!e.last || (e.last.live && r.state !== "running"))) return p;
    return e.last;
  }

  private entry(r: LoadedRun) {
    let e = this.runs.get(r.dir);
    if (!e) this.runs.set(r.dir, (e = { last: null, running: null, key: "", at: 0 }));
    return e;
  }

  private refresh(r: LoadedRun, e: ReturnType<Analyzer["entry"]>): Promise<AnalysisResult | null> | null {
    const n = rounds(r.data);
    const key = r.state === "running" ? "running" : `${r.state}|${n}`;
    const stale = key !== e.key || (r.state === "running" && n !== e.last?.rounds && Date.now() - e.at >= LIVE_EVERY_MS);
    if (!stale || e.running) return e.running;
    e.key = key;
    e.at = Date.now();
    e.running = this.ask(r.dir)
      .then((res) => (e.last = res))
      .catch((err) => {
        console.error(`analysis of ${r.dir}:`, err);
        e.key = ""; // try again next time
        return e.last;
      })
      .finally(() => (e.running = null));
    return e.running;
  }
}
