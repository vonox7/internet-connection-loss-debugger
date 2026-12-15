// What the run page's tabs show beyond the overview: the probes' latency percentiles, the
// quiet vs load table, the trend charts, routes and markings. From the same pass over the
// rounds as the summary (analysis/summary.ts).

import { RANK_DEST, RANK_ONT, isIcmp } from "../schema/files.ts";
import { type RunData, RESENT, loadWindows, rounds } from "./model.ts";
import { type HourTable, lossPerHour } from "./overtime.ts";
import { moreLoss } from "./summary.ts";
import { type IspKind, TRAFFIC_LEVELS, type Tracker, probeKbps } from "./tracker.ts";
import { type TrendChart, trendCharts, trends } from "./trends.ts";
import { type Candidate, type IntervalView, atTimer, scanViews, significance } from "./timers.ts";

export interface LoadCell {
  lossPct: number;
  /** ms slower than the quiet median: median and 95th percentile of the probes */
  p50: number | null;
  p95: number | null;
  /** clearly more loss than quiet */
  worse: boolean;
}

export interface LoadRow {
  key: string;
  rounds: number;
  /** per probe group, as in `groups`; null: no probes of it */
  cells: (LoadCell | null)[];
}

export interface RunDetails {
  /** per target, in run.json order: latency percentiles over the whole run (ms) */
  probes: { p50: number | null; p95: number | null }[];
  load: { groups: string[]; rows: LoadRow[] };
  trends: TrendChart[];
  /** the statistically significant timers, to tag the losses at their moments */
  timers: { period: number; phase: number; window: number; drift: number | null; drift_fit: [number, number, number] | null }[];
  /** the regular loss intervals: the whole run and, on a run over 10 min, its last 5 min
   *  (the TUI's Timeline view); the rows to show, best first */
  intervals: IntervalView[];
  /** per protocol the ISP side's loss per hour, ping split by timer */
  lossPerHour: HourTable[];
  /** per kind, the losses at a statistically significant timer: [send time, share of the
   *  ISP-side probes of that kind lost, the timer's index] */
  timerLoss: Record<IspKind, [number, number, number][]>;
  raw: {
    /** per ICMP target: name, reply TTL, its changes, reply markings (TOS byte: count) */
    routes: { name: string; ttl: number | null; changes: number; lastChange: number | null; tos: [number, number][] }[];
    /** this Mac's own traffic in the last 10 s of the run, without the probes' (kbit/s) */
    traffic: { down: number; up: number; own: number; inputErrors: number } | null;
    /** the last 5 minutes: worst send / read delay, replies read too late */
    quality: { sendMs: number; readMs: number; misread: number } | null;
    statusRuns: number;
  };
}

/** pct() in netdiag.py: the p-th percentile, interpolated (of sorted values) */
function pct(sorted: Float64Array, p: number): number | null {
  if (!sorted.length) return null;
  const k = ((sorted.length - 1) * p) / 100;
  const lo = Math.trunc(k), hi = Math.min(lo + 1, sorted.length - 1);
  return sorted[lo]! + (sorted[hi]! - sorted[lo]!) * (k - lo);
}

export function details(d: RunData, tr: Tracker, tzMinutes: number, timers: Candidate[] = [], live = false): RunDetails {
  const n = rounds(d);
  const T = d.targets;
  const buf = new Float64Array(n);
  const probes = T.map((_, i) => {
    const v = d.rtt[i]!.view();
    let k = 0;
    for (let r = 0; r < n; r++) {
      const x = v[r]!;
      if (!Number.isNaN(x) && x !== RESENT) buf[k++] = x;
    }
    const s = buf.subarray(0, k).sort();
    return { p50: pct(s, 50), p95: pct(s, 95) };
  });

  // quiet vs load (load_rows in netdiag.py)
  const groups = tr.loadGroups.map(([g]) => g);
  const rows: LoadRow[] = [];
  const quiet = tr.load.get("quiet");
  if (tr.load.size >= 2) {
    const tests = Math.max(1, (tr.load.size - 1) * tr.loadGroups.length);
    const order = (k: string) => [k.split(" ")[0] !== "down" ? 1 : 0, k.split(" ")[0] !== "up" ? 1 : 0, Number(k.split(" ")[1])];
    const keys = ["quiet",
      ...[...tr.load.keys()].filter((k) => k !== "quiet" && !k.startsWith("traffic")).sort((a, b) => {
        const x = order(a), y = order(b);
        return x[0]! - y[0]! || x[1]! - y[1]! || x[2]! - y[2]!;
      }),
      ...TRAFFIC_LEVELS.map(([label]) => label).filter((l) => tr.load.has(l))];
    for (const key of keys) {
      const st = tr.load.get(key);
      if (!st) continue;
      rows.push({
        key, rounds: tr.loadRounds.get(key) ?? 0,
        cells: groups.map((gname) => {
          const g = st.get(gname);
          if (!g || !g[0]) return null;
          let p50: number | null = null, p95: number | null = null;
          const total = [...g[2].values()].reduce((a, x) => a + x, 0);
          let acc = 0;
          for (const v of [...g[2].keys()].sort((a, b) => a - b)) {
            acc += g[2].get(v)!;
            if (p50 === null && acc >= total / 2) p50 = v;
            if (acc >= 0.95 * total) {
              p95 = v;
              break;
            }
          }
          const q = quiet?.get(gname);
          return {
            lossPct: (100 * g[1]) / g[0], p50, p95,
            worse: key !== "quiet" && moreLoss(g as unknown as number[], q as unknown as number[] | undefined, tests),
          };
        }),
      });
    }
  }

  const routes = T.flatMap((t, i) => isIcmp(t) ? [{
    name: t.name, ttl: d.ttl[i] ?? null, changes: d.ttlChanges[i]!.length,
    lastChange: d.ttlChanges[i]!.at(-1)?.[0] ?? null,
    tos: [...d.replyTos[i]!].sort((a, b) => b[1] - a[1]).slice(0, 2),
  }] : []);
  const tf = d.traffic;
  let traffic: RunDetails["raw"]["traffic"] = null;
  if (tf.length > 2) {
    const a = tf[Math.max(0, tf.length - 11)]!, b = tf[tf.length - 1]!;
    const sec = Math.max(1, b.t - a.t), own = probeKbps(d);
    traffic = {
      down: Math.max(0, (b.bytesIn - a.bytesIn) * 8 / 1000 / sec - own),
      up: Math.max(0, (b.bytesOut - a.bytesOut) * 8 / 1000 / sec - own),
      own, inputErrors: b.inputErrors - tf[0]!.inputErrors,
    };
  }
  const q = [...d.quality.values()].sort((a, b) => a[0] - b[0]).slice(-5);
  // the regular loss intervals, as the TUI's Timeline view
  const ts = d.t.view();
  const first = ts[0]!, last = ts[n - 1]!;
  const windows = loadWindows(d);
  const views = scanViews(tr.lossT, first, last, d.run.interval, 300, 5, windows);
  const whole = views[0]!.found;
  const intervals = views.map((v) => {
    // the (possibly) significant ones; the whole run fills up to 4 rows with the best guesses,
    // the last minutes show just the best guess without any
    let found = v.found;
    if (v.label === "whole run") found = found.filter((c, i) => significance(c) || i < 4);
    else {
      const sig = found.filter((c) => significance(c));
      found = sig.length ? sig : found.slice(0, 1);
    }
    return { ...v, found };
  });
  const sig = whole.filter((c) => significance(c) === 2);
  const timerLoss = { icmp: [], tcpLost: [], tcpResent: [], udp: [] } as Record<IspKind, [number, number, number][]>;
  for (const kind of Object.keys(timerLoss) as IspKind[]) {
    for (const [t, share] of tr.ispLoss[kind]) {
      const k = sig.findIndex((c) => atTimer(c, t));
      if (k >= 0) timerLoss[kind].push([t, share, k]);
    }
  }
  const isp = T.filter((t) => t.rank > RANK_ONT);
  const has = { icmp: isp.some(isIcmp), tcp: isp.some((t) => !!t.port), udp: isp.some((t) => !!t.udp) };
  const perHour = lossPerHour(tr.ispLoss, first, last, d.run.interval, whole, live, windows, tzMinutes, has);

  return {
    probes,
    intervals,
    lossPerHour: perHour,
    timerLoss,
    load: { groups, rows },
    trends: trendCharts(trends(d, tr), tzMinutes),
    timers: timers.map((c) => ({ period: c.period, phase: c.phase, window: c.window, drift: c.drift ?? null, drift_fit: c.drift_fit ?? null })),
    raw: {
      routes, traffic,
      quality: q.length ? { sendMs: Math.max(...q.map((r) => r[1])), readMs: Math.max(...q.map((r) => r[2])), misread: q.reduce((a, r) => a + r[3], 0) } : null,
      statusRuns: d.statusRuns,
    },
  };
}

export { RANK_DEST };
