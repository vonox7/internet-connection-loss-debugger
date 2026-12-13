// Reads run folders from disk: the run list, and one run at a time into memory (RunData),
// growing it as its files grow. The only module that touches the run folders.

import { existsSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import {
  type EventJson, type LiveJson, type RunJson, type SummaryJson,
  RANK_ONT, RUN_VERSION,
} from "../schema/files.ts";
import { type RunData, addLog, addProbe, emptyRun } from "../analysis/model.ts";
import type { RunListEntry, RunState } from "../schema/api.ts";

const NEWLINE = 0x0a;

/** Reads a JSON Lines file from where it left off: only complete lines, so a line being
 *  written (or cut off by a crash) is read once it's complete. */
export class JsonlTail {
  offset = 0;
  constructor(readonly path: string) {}

  /** Hand each record added since the last call to `each`, in order. A line that isn't
   *  valid JSON is skipped. Reads in chunks, so a big file never sits in memory as text. */
  async read(each: (record: unknown) => void, chunk = 16 << 20): Promise<number> {
    const file = Bun.file(this.path);
    if (!(await file.exists())) return 0;
    let count = 0;
    while (file.size > this.offset) {
      const bytes = new Uint8Array(await file.slice(this.offset, this.offset + chunk).arrayBuffer());
      const last = bytes.lastIndexOf(NEWLINE);
      if (last < 0) {
        if (bytes.length < chunk) break; // only a line still being written
        chunk *= 2; // a line longer than the chunk
        continue;
      }
      this.offset += last + 1;
      const text = new TextDecoder().decode(bytes.subarray(0, last));
      for (const line of text.split("\n")) {
        if (!line.trim()) continue;
        let rec: unknown;
        try {
          rec = JSON.parse(line);
        } catch {
          continue; // a line cut off by a crash in the middle of the file
        }
        each(rec);
        count++;
      }
    }
    return count;
  }
}

async function readJson<T>(path: string): Promise<T | null> {
  try {
    return (await Bun.file(path).json()) as T;
  } catch {
    return null;
  }
}

/** "running" (live.json fresh, its process alive), "finished", or "cut off": run_state() in
 *  netdiag.py. */
export async function runState(dir: string): Promise<RunState> {
  const live = await readJson<LiveJson>(join(dir, "live.json"));
  if (!live) return "cut off";
  if (live.state === "finished") return "finished";
  let alive = false;
  if (typeof live.pid === "number") {
    try {
      process.kill(live.pid, 0);
      alive = true;
    } catch {
      alive = false;
    }
  }
  return alive && Date.now() / 1000 - (live.updated ?? 0) < 5 ? "running" : "cut off";
}

/** The wall time of the last complete round in probes.jsonl, without reading all of it. */
async function lastRoundTime(dir: string): Promise<number | null> {
  const file = Bun.file(join(dir, "probes.jsonl"));
  if (!(await file.exists())) return null;
  const tail = await file.slice(Math.max(0, file.size - 16384)).text();
  const lines = tail.split("\n");
  // the first piece may be cut by the slice, the last by a writer
  for (let i = lines.length - 2; i >= 1; i--) {
    try {
      return (JSON.parse(lines[i]!) as { t: number }).t;
    } catch {
      continue;
    }
  }
  return null;
}

/** run ids are folder names like 20261213-214456 */
export const isRunId = (id: string): boolean => /^\d{8}-\d{6}$/.test(id);

export class RunStore {
  private cache = new Map<string, { data: Promise<LoadedRun>; used: number }>();

  constructor(readonly logsDir: string) {
    // runs nobody looked at for 5 minutes leave memory
    setInterval(() => {
      const old = Date.now() - 5 * 60_000;
      for (const [id, c] of this.cache) if (c.used < old) this.cache.delete(id);
    }, 60_000).unref();
  }

  dir(id: string): string {
    return join(this.logsDir, id);
  }

  async list(): Promise<RunListEntry[]> {
    if (!existsSync(this.logsDir)) return [];
    const ids = readdirSync(this.logsDir).filter(isRunId).sort().reverse();
    const rows = await Promise.all(ids.map((id) => this.listEntry(id)));
    return rows.filter((r): r is RunListEntry => r !== null);
  }

  private async listEntry(id: string): Promise<RunListEntry | null> {
    const dir = this.dir(id);
    const run = await readJson<RunJson>(join(dir, "run.json"));
    if (!run || run.version !== RUN_VERSION) return null;
    const state = await runState(dir);
    // while running, a summary.json would be from a `report` run on it meanwhile
    const summary = state === "running" ? null : await readJson<SummaryJson>(join(dir, "summary.json"));
    let span = 0;
    if (summary) span = summary.end - summary.start;
    else {
      const last = await lastRoundTime(dir);
      if (last !== null) span = last - run.start;
    }
    return {
      id,
      start: run.start,
      span: Math.max(0, span),
      state,
      linkLabel: run.link_label,
      setup: run.setup,
      interval: run.interval,
      ispLossPct: summary ? ispLoss(summary) : null,
      slept: !!summary?.slept,
      hasReport: !!summary,
    };
  }

  /** A run, read into memory once and then kept up to date (cheap when nothing changed). */
  async get(id: string): Promise<LoadedRun | null> {
    if (!isRunId(id) || !existsSync(join(this.dir(id), "run.json"))) return null;
    let c = this.cache.get(id);
    if (!c) {
      c = { data: LoadedRun.open(this.dir(id)), used: Date.now() };
      this.cache.set(id, c);
    }
    c.used = Date.now();
    try {
      const r = await c.data;
      await r.refresh();
      return r;
    } catch (e) {
      this.cache.delete(id);
      throw e;
    }
  }
}

/** median loss of the ISP-side ICMP targets, as the TUI's run list shows it */
export function ispLoss(s: SummaryJson): number | null {
  const v = s.targets
    .filter((t) => t.rank > RANK_ONT && !t.extra && t.probe === "icmp" && !t.silent)
    .map((t) => t.loss_pct)
    .sort((a, b) => a - b);
  if (!v.length) return null;
  const m = v.length >> 1;
  return v.length % 2 ? v[m]! : (v[m - 1]! + v[m]!) / 2;
}

/** One run in memory, plus its derived files (summary.json, events.json) when present. */
export class LoadedRun {
  private probes: JsonlTail;
  private log: JsonlTail;
  summary: SummaryJson | null = null;
  events: EventJson[] | null = null;
  state: RunState = "cut off";
  /** mtime of summary.json (0: none): changes when `report` writes it */
  summaryMtime = 0;

  private constructor(readonly dir: string, readonly data: RunData) {
    this.probes = new JsonlTail(join(dir, "probes.jsonl"));
    this.log = new JsonlTail(join(dir, "log.jsonl"));
  }

  static async open(dir: string): Promise<LoadedRun> {
    const run = await readJson<RunJson>(join(dir, "run.json"));
    if (!run) throw new Error(`${dir}: no readable run.json`);
    if (run.version !== RUN_VERSION) {
      throw new Error(`${dir}: run.json version ${run.version}, this viewer reads version ${RUN_VERSION}`);
    }
    return new LoadedRun(dir, emptyRun(run));
  }

  get id(): string {
    return this.dir.split("/").pop()!;
  }

  private reading: Promise<void> | null = null;

  /** Read what's new in the run's files. Requests that come in together share one read:
   *  two reads from the same offset would add the same rounds twice. */
  refresh(): Promise<void> {
    this.reading ??= this.read().finally(() => (this.reading = null));
    return this.reading;
  }

  private async read(): Promise<void> {
    await this.log.read((r) => addLog(this.data, r as { type: string }));
    await this.probes.read((p) => addProbe(this.data, p as { t: number; rtt: unknown[] }));
    this.state = await runState(this.dir);
    const path = join(this.dir, "summary.json");
    const mtime = existsSync(path) ? statSync(path).mtimeMs : 0;
    if (mtime !== this.summaryMtime) {
      this.summaryMtime = mtime;
      this.summary = mtime ? await readJson<SummaryJson>(path) : null;
      this.events = await readJson<EventJson[]>(join(this.dir, "events.json"));
    }
  }
}
