// The timer detector: do the losses recur at the same moment of a fixed cycle (a device on
// the path running a periodic job)? period_scan(), find_period(), scan_views() in netdiag.py.

import type { LoadWindow } from "./model.ts";
import { binomTail, mean, median, mod, pyRound } from "./py.ts";

export interface Candidate {
  period: number;
  /** moment in the cycle (s), counted from the epoch, so it matches the wall clock */
  phase: number;
  /** 10th to 90th percentile of the hits' moments, plus one probe interval (s) */
  spread: number;
  hits: number;
  cycles: number;
  expected: number;
  p: number;
  p_adj: number;
  window: number;
  /** seconds per hour the moment moves (0 = none measurable, null = can't tell yet) */
  drift?: number | null;
  drift_fit?: [number, number, number];
}

export interface Periodic extends Candidate {
  share: number;
  seconds: number[] | null;
  start: number;
  first_hit?: string | null;
}

/** 2 = statistically significant, 1 = possibly (a longer run would tell), 0 = not */
export function significance(c: Candidate): 0 | 1 | 2 {
  return c.p_adj <= 1e-4 && c.hits >= 4 ? 2 : c.p_adj <= 1e-3 ? 1 : 0;
}

/** distance of t from the candidate's moment, in (-P/2, P/2] */
const off = (t: number, phase: number, P: number) => mod(t - phase + P / 2, P) - P / 2;

/** Candidate loss intervals, most convincing first (see period_scan in netdiag.py). */
export function periodScan(
  times: number[], start: number, end: number, interval = 0.05, maxPeriod = 300,
  masked = 0, loaded = 0, skip: number | null = null,
): Candidate[] {
  const dur = end - start;
  const bursts: number[] = [];
  for (const t of [...times].sort((a, b) => a - b)) {
    // a loss spanning a few rounds counts once
    if (!bursts.length || t - bursts[bursts.length - 1]! > 0.3) bursts.push(t);
  }
  if (bursts.length < 4 || dur < 60) return [];
  const periods: number[] = [];
  for (let P = interval <= 0.2 ? 1 : 5; P <= Math.trunc(Math.min(maxPeriod, dur / 3)); P++) {
    if (!skip || P % skip) periods.push(P);
  }
  const quiet = dur * (1 - loaded);
  const rate = bursts.length / (quiet * (1 - masked));
  const found: Candidate[] = [];
  let tests = 0;
  const B = bursts.length;
  const phase = new Float64Array(2 * B), cyc = new Int32Array(2 * B);
  const ph = new Float64Array(B), bucket = new Int32Array(B), bucketStart = new Int32Array(B + 1);
  for (const P of periods) {
    const w = Math.min(0.5, P / 8);
    const pCycle = 1 - Math.exp(-rate * (w + interval));
    tests += Math.min(P / w, B);
    // (phase, cycle) sorted as Python sorts the tuples: by phase, then by cycle. The phases
    // spread over the cycle, so a bucket sort; bursts come in time order and the sort is
    // stable, so equal phases keep their cycles in order.
    bucketStart.fill(0);
    for (let i = 0; i < B; i++) {
      const p = bursts[i]! % P; // times are positive: % is Python's
      ph[i] = p;
      bucket[i] = Math.min(B - 1, Math.floor((p / P) * B));
      bucketStart[bucket[i]! + 1]!++;
    }
    for (let b = 0; b < B; b++) bucketStart[b + 1]! += bucketStart[b]!;
    for (let i = 0; i < B; i++) {
      const at = bucketStart[bucket[i]!]!++;
      phase[at] = ph[i]!;
      cyc[at] = (bursts[i]! - ph[i]!) / P; // exact, like Python's t // P
    }
    // within the buckets (now ordered): insertion sort, stable
    for (let i = 1; i < B; i++) {
      const p = phase[i]!, c = cyc[i]!;
      let k = i - 1;
      while (k >= 0 && phase[k]! > p) {
        phase[k + 1] = phase[k]!;
        cyc[k + 1] = cyc[k]!;
        k--;
      }
      phase[k + 1] = p;
      cyc[k + 1] = c;
    }
    for (let i = 0; i < B; i++) {
      phase[i + B] = phase[i]! + P;
      cyc[i + B] = cyc[i]! - 1;
    }
    // distinct cycles inside the window: a count per cycle (cycles of this run, one before)
    const c0 = Math.floor(bursts[0]! / P) - 1;
    const count = new Int32Array(Math.floor(bursts[B - 1]! / P) - c0 + 1);
    let distinct = 0;
    let top: [number, number, number] | null = null;
    let j = 0;
    for (let i = 0; i < B; i++) {
      const p0 = phase[i]!;
      while (j < i + B && phase[j]! - p0 <= w) {
        if (count[cyc[j]! - c0]!++ === 0) distinct++;
        j++;
      }
      if (top === null || distinct > top[0]) {
        const qs = phase.subarray(i, j);
        const L = qs.length;
        const spread = qs[Math.trunc((L - 1) * 9 / 10)]! - qs[Math.trunc((L - 1) / 10)]! + interval;
        // qs is sorted: its median directly
        const med = L % 2 ? qs[L >> 1]! : (qs[L / 2 - 1]! + qs[L / 2]!) / 2;
        top = [distinct, mod(med, P), spread];
      }
      if (--count[cyc[i]! - c0]! === 0) distinct--;
    }
    const cycles = Math.ceil(quiet / P);
    const hits = Math.min(top![0], cycles);
    found.push({
      period: P, phase: top![1], spread: top![2], hits, cycles,
      expected: pyRound(cycles * pCycle, 1), p: binomTail(cycles, hits, pCycle), p_adj: 1, window: w,
    });
  }
  // many intervals and positions were tried and only the best is shown: Bonferroni
  for (const c of found) c.p_adj = Math.min(1, c.p * tests);
  found.sort((a, b) => a.p - b.p);
  // A timer every 30 s makes every 6 s look regular too; take the multiple if its slot holds
  // clearly more than a real 6 s timer would put there (see period_scan in netdiag.py).
  let changed = true;
  while (found.length && changed) {
    changed = false;
    const best = found[0]!, P = best.period;
    for (const m of [...found].sort((a, b) => a.period - b.period)) {
      const k = Math.trunc(m.period / P);
      if (m.period > P && m.period % P === 0 && significance(m)
          && m.hits >= (1 + 1 / k) / 2 * best.hits
          && Math.abs(off(m.phase, best.phase, P)) <= best.window + m.window) {
        found.splice(found.indexOf(m), 1);
        found.unshift(m);
        changed = true;
        break;
      }
    }
  }
  return found;
}

/** How fast the moment of a timer moves (s per hour), from a line fit through the hits;
 *  0 = no measurable drift, null = too few hits or under 30 min. Sets c.drift_fit. */
export function phaseDrift(c: Candidate, times: number[]): number | null {
  const P = c.period, ph = c.phase, w = c.window;
  const pts: [number, number][] = [];
  for (const t of times) {
    const o = off(t, ph, P);
    if (Math.abs(o) <= w / 2) pts.push([t, o]);
  }
  if (pts.length < 8 || pts[pts.length - 1]![0] - pts[0]![0] < 1800) return null;
  const mt = mean(pts.map((p) => p[0])), md = mean(pts.map((p) => p[1]));
  let v = 0, cov = 0;
  for (const [t, o] of pts) {
    v += (t - mt) ** 2;
    cov += (t - mt) * (o - md);
  }
  const slope = cov / v;
  let resid = 0;
  for (const [t, o] of pts) resid += (o - md - slope * (t - mt)) ** 2;
  const se = Math.sqrt(resid / (pts.length - 2) / v);
  c.drift_fit = [mt, md, slope];
  return Math.abs(slope) > 3 * se ? slope * 3600 : 0;
}

/** The stream tests' interval in whole seconds (null if fewer than 3 tests). */
export function streamGrid(windows: LoadWindow[]): number | null {
  const starts = windows.filter((w) => w[1] > w[0]).map((w) => w[0]);
  if (starts.length < 3) return null;
  return Math.max(1, Math.round(median(starts.slice(1).map((b, i) => b - starts[i]!))));
}

/** Share of [start, end] under a stream test's load (at most 0.9). */
export function loadedShare(windows: LoadWindow[], start: number, end: number): number {
  let busy = 0;
  for (const [a, b] of windows) busy += Math.max(0, Math.min(b, end) - Math.max(a, start));
  return Math.min(0.9, busy / Math.max(1e-9, end - start));
}

/** Second(s) of the minute a candidate hits, if its period divides a minute. */
export function wallSeconds(c: Candidate): number[] | null {
  const P = c.period;
  if (60 % P) return null;
  return Array.from({ length: 60 / P }, (_, k) => mod(c.phase + k * P, 60)).sort((a, b) => a - b);
}

/** The loss intervals of a whole run (scan_views(..., guesses=0) and find_period() in
 *  netdiag.py, which start with the same scan):
 *  - timers: all (possibly) significant intervals, each explaining its losses away before
 *    the next is looked for;
 *  - periodic: the best interval, if statistically significant. */
export function scanTimers(lossT: number[], start: number, end: number, interval: number, windows: LoadWindow[]): { timers: Candidate[]; periodic: Periodic | null } {
  const grid = streamGrid(windows);
  const loaded = loadedShare(windows, start, end);
  let times = lossT.filter((t) => t >= start);
  const timers: Candidate[] = [];
  let masked = 0;
  let periodic: Periodic | null = null;
  while (timers.length < 8) {
    const cands = periodScan(times, start, end, interval, 300, masked, loaded, grid);
    if (!timers.length && cands[0] && significance(cands[0]) === 2) periodic = periodicOf(cands[0], lossT, start);
    if (!cands.length || !significance(cands[0]!)) break;
    const c = cands[0]!;
    c.drift = phaseDrift(c, times);
    timers.push(c);
    // losses this interval explains don't count for the next one, nor does their time
    times = times.filter((t) => Math.abs(off(t, c.phase, c.period)) > c.window);
    masked = Math.min(0.9, masked + 2 * c.window / c.period);
  }
  return { timers, periodic };
}

function periodicOf(best: Candidate, times: number[], start: number): Periodic {
  const P = best.period, w = best.window;
  const share = times.filter((t) => Math.abs(off(t, best.phase, P)) <= w / 2).length / times.length;
  const out: Periodic = { ...best, share, seconds: wallSeconds(best), start };
  out.drift = phaseDrift(out, [...times].sort((a, b) => a - b));
  return out;
}

export { off as cycleOffset };

/** One view of the loss intervals (scan_views in netdiag.py): the whole run or its last
 *  minutes, with the candidates found, best first. */
export interface IntervalView {
  label: string;
  start: number;
  end: number;
  /** losses (rounds with a loss, a burst counting once) */
  losses: number;
  /** the probe interval (s) */
  interval: number;
  found: Candidate[];
}

/** Loss intervals for the whole run and, once it's long enough, the last `windowS` seconds
 *  (null: whole run only). Candidates: all (possibly) significant ones, filled up to `guesses`
 *  with the best others. As scan_views in netdiag.py. */
export function scanViews(lossT: number[], first: number, end: number, interval: number, windowS: number | null, guesses: number, windows: LoadWindow[]): IntervalView[] {
  const views: [string, number][] = [["whole run", first]];
  // the moment of a timer can drift
  if (windowS && end - first > 2 * windowS) views.push([`last ${Math.floor(windowS / 60)} min`, end - windowS]);
  const grid = streamGrid(windows);
  return views.map(([label, start]) => {
    const loaded = loadedShare(windows, start, end);
    let times = lossT.filter((t) => t >= start);
    const losses = times.filter((t, i) => !i || t - times[i - 1]! > 0.3).length;
    const found: Candidate[] = [];
    let masked = 0;
    while (found.length < 8) {
      const cands = periodScan(times, start, end, interval, 300, masked, loaded, grid);
      // the best guesses, plus any further (possibly) significant ones
      if (!cands.length || (found.length >= guesses && !significance(cands[0]!))) break;
      const c = cands[0]!;
      c.drift = phaseDrift(c, times);
      found.push(c);
      times = times.filter((t) => Math.abs(off(t, c.phase, c.period)) > c.window);
      masked = Math.min(0.9, masked + 2 * c.window / c.period);
    }
    return { label, start, end, losses, interval, found };
  });
}

/** Is a loss at time `t` one of timer `c`'s (within its window around its moment, following
 *  the drift if there is one)? at_timer in netdiag.py. */
export function atTimer(c: Pick<Candidate, "period" | "phase" | "window" | "drift" | "drift_fit">, t: number): boolean {
  let d = off(t, c.phase, c.period);
  if (c.drift && c.drift_fit) {
    const [mt, md, slope] = c.drift_fit;
    d -= md + slope * (t - mt);
  }
  return Math.abs(d) <= c.window;
}
