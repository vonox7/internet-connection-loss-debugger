// Sums of a run's rounds into chart bins. A bin is always a whole number of rounds, and bins
// line up with the run's first round: bins with different numbers of rounds would draw a
// fake regular pattern, and that's what this tool looks for.

import { type RunData, type Groups, RESENT, loadWindows, rounds } from "./model.ts";

export interface SeriesRequest {
  /** wall time range (s); default the whole run */
  from?: number;
  to?: number;
  /** how many bins the chart can show (its width in physical pixels) */
  bins: number;
}

/** Columns, one entry per bin. Loss shares are % of all the bin's probes, split by when they
 *  were lost: on the quiet line, or during a stream test (`…Load`); the two add up to the
 *  bin's loss. A bin without a stream test has only the quiet part. */
export interface Series {
  interval: number;
  roundsPerBin: number;
  /** index of the first bin here on the run's bin grid (bin b = rounds b·k … (b+1)·k − 1) */
  firstBin: number;
  /** the whole run's time range, for the zoom-out */
  runStart: number;
  runEnd: number;
  /** wall time of the bin's first round, and of the round after its last */
  t0: number[];
  t1: number[];
  /** rounds in the bin, and how many of them were quiet (not during a stream test) */
  rounds: number[];
  quiet: number[];
  /** ISP side (after the home router / ONT): share of the group's probes lost, % */
  icmp: number[];
  tcpLost: number[];
  tcpResent: number[];
  udp: number[];
  /** the same, lost during a stream test */
  icmpLoad: number[];
  tcpLostLoad: number[];
  tcpResentLoad: number[];
  udpLoad: number[];
  /** quiet rounds where every ISP-side ICMP target lost its probe (a full outage) */
  outages: number[];
  /** the ISP's first router, ms over the bin's answered probes (null: none answered) */
  latMin: (number | null)[];
  latP50: (number | null)[];
  latMax: (number | null)[];
  /** names of what's in it, for labels */
  groups: { icmp: string[]; tcp: string[]; udp: string[]; firstHop: string | null };
  /** per probe (run.json order), when asked for (the Probes tab) */
  probes?: ProbeBins[];
}

/** One probe's bins: lost and resent, % of its probes (resent = TCP got it through on a
 *  resend), on the quiet line and during a stream test (`…Load`); its answers' fastest /
 *  median / slowest ms. */
export interface ProbeBins {
  lost: number[];
  resent: number[];
  lostLoad: number[];
  resentLoad: number[];
  min: (number | null)[];
  p50: (number | null)[];
  max: (number | null)[];
}

const PROBE_COLUMNS = ["lost", "resent", "lostLoad", "resentLoad", "min", "p50", "max"] as const;

/** first index with t[i] >= x in a sorted array */
export function lowerBound(t: Float64Array, x: number, hi = t.length): number {
  let lo = 0;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (t[mid]! < x) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/** Per round: is it inside a stream test's load window? */
export function loadedMask(d: RunData, n: number, from = 0): Uint8Array {
  const t = d.t.view();
  const mask = new Uint8Array(n);
  for (const [start, end] of loadWindows(d)) {
    if (end <= (t[from] ?? Infinity)) continue;
    for (let i = Math.max(from, lowerBound(t, start, n)); i < n && t[i]! < end; i++) mask[i] = 1;
  }
  return mask;
}

const round3 = (x: number) => Math.round(x * 1000) / 1000;

/** Which bins a chart gets: k rounds per bin, bins b0 … b1 − 1 on the run's grid. */
export interface BinPlan {
  k: number;
  b0: number;
  b1: number;
  /** rounds in the run */
  n: number;
}

export function plan(d: RunData, req: SeriesRequest): BinPlan {
  const n = rounds(d);
  const t = d.t.view();
  const runStart = n ? t[0]! : d.run.start;
  const runEnd = n ? t[n - 1]! : d.run.start;
  const from = Math.max(req.from ?? runStart, runStart);
  const to = Math.min(req.to ?? runEnd, runEnd);
  const r0 = lowerBound(t, from, n);
  const r1 = Math.max(r0, Math.min(n, lowerBound(t, to, n) + 1));
  const wanted = Math.max(1, Math.min(20000, Math.floor(req.bins)));
  const k = Math.max(1, Math.ceil((r1 - r0) / wanted));
  // aligned to the run's first round: a bin covers rounds [b·k, (b+1)·k)
  return { k, b0: Math.floor(r0 / k), b1: Math.ceil(r1 / k), n };
}

export function series(d: RunData, g: Groups, req: SeriesRequest, probes = false): Series {
  const p = plan(d, req);
  return bins(d, g, p.k, p.b0, p.b1, probes);
}

/** Bins b0 … b1 − 1 of k rounds each (a live update recomputes only the last ones). */
export function bins(d: RunData, g: Groups, k: number, b0: number, b1: number, probes = false): Series {
  const n = rounds(d);
  const t = d.t.view();
  const runStart = n ? t[0]! : d.run.start;
  const runEnd = n ? t[n - 1]! : d.run.start;
  b1 = Math.min(b1, Math.ceil(n / k));
  b0 = Math.min(b0, b1);
  const loaded = loadedMask(d, n, b0 * k);
  const rtt = d.rtt.map((c) => c.view());
  const out: Series = {
    interval: d.run.interval,
    roundsPerBin: k,
    firstBin: b0,
    runStart,
    runEnd,
    t0: [], t1: [], rounds: [], quiet: [],
    icmp: [], tcpLost: [], tcpResent: [], udp: [], outages: [],
    icmpLoad: [], tcpLostLoad: [], tcpResentLoad: [], udpLoad: [],
    latMin: [], latP50: [], latMax: [],
    groups: {
      icmp: g.isp.icmp.map((i) => d.targets[i]!.name),
      tcp: g.isp.tcp.map((i) => d.targets[i]!.name),
      udp: g.isp.udp.map((i) => d.targets[i]!.name),
      firstHop: g.firstHop === null ? null : d.targets[g.firstHop]!.name,
    },
  };
  const lat: number[] = [];
  const per: ProbeBins[] | undefined = probes
    ? d.targets.map(() => ({ lost: [], resent: [], lostLoad: [], resentLoad: [], min: [], p50: [], max: [] }))
    : undefined;
  const answers = new Float64Array(k);
  for (let b = b0; b < b1; b++) {
    const lo = b * k;
    const hi = Math.min(n, lo + k);
    let quiet = 0, outages = 0;
    // [quiet line, during a stream test]
    const icmp = [0, 0], tcpLost = [0, 0], tcpResent = [0, 0], udp = [0, 0];
    lat.length = 0;
    for (let r = lo; r < hi; r++) {
      if (g.firstHop !== null) {
        const v = rtt[g.firstHop]![r]!;
        if (v >= 0) lat.push(v);
      }
      const L = loaded[r]!;
      if (!L) quiet++;
      let lostIcmp = 0;
      for (const i of g.isp.icmp) if (Number.isNaN(rtt[i]![r]!)) lostIcmp++;
      if (g.isp.icmp.length) {
        icmp[L]! += lostIcmp / g.isp.icmp.length;
        if (!L && lostIcmp === g.isp.icmp.length) outages++;
      }
      if (g.isp.tcp.length) {
        let lost = 0, resent = 0;
        for (const i of g.isp.tcp) {
          const v = rtt[i]![r]!;
          if (Number.isNaN(v)) lost++;
          else if (v === RESENT) resent++;
        }
        tcpLost[L]! += lost / g.isp.tcp.length;
        tcpResent[L]! += resent / g.isp.tcp.length;
      }
      if (g.isp.udp.length) {
        let lost = 0;
        for (const i of g.isp.udp) if (Number.isNaN(rtt[i]![r]!)) lost++;
        udp[L]! += lost / g.isp.udp.length;
      }
    }
    const pct = (x: number) => round3((100 * x) / (hi - lo));
    if (per) {
      for (let i = 0; i < per.length; i++) {
        const col = rtt[i]!;
        const lost = [0, 0], resent = [0, 0];
        let m = 0;
        for (let r = lo; r < hi; r++) {
          const v = col[r]!;
          if (v >= 0) answers[m++] = v;
          if (Number.isNaN(v)) lost[loaded[r]!]!++;
          else if (v === RESENT) resent[loaded[r]!]!++;
        }
        const pb = per[i]!;
        pb.lost.push(pct(lost[0]!));
        pb.resent.push(pct(resent[0]!));
        pb.lostLoad.push(pct(lost[1]!));
        pb.resentLoad.push(pct(resent[1]!));
        if (m) {
          const a = answers.subarray(0, m).sort();
          pb.min.push(round3(a[0]!));
          pb.p50.push(round3(a[m >> 1]!));
          pb.max.push(round3(a[m - 1]!));
        } else {
          pb.min.push(null);
          pb.p50.push(null);
          pb.max.push(null);
        }
      }
    }
    out.t0.push(t[lo]!);
    out.t1.push(hi < n ? t[hi]! : t[hi - 1]! + d.run.interval);
    out.rounds.push(hi - lo);
    out.quiet.push(quiet);
    out.icmp.push(pct(icmp[0]!));
    out.tcpLost.push(pct(tcpLost[0]!));
    out.tcpResent.push(pct(tcpResent[0]!));
    out.udp.push(pct(udp[0]!));
    out.icmpLoad.push(pct(icmp[1]!));
    out.tcpLostLoad.push(pct(tcpLost[1]!));
    out.tcpResentLoad.push(pct(tcpResent[1]!));
    out.udpLoad.push(pct(udp[1]!));
    out.outages.push(outages);
    if (lat.length) {
      lat.sort((a, b) => a - b);
      out.latMin.push(round3(lat[0]!));
      out.latP50.push(round3(lat[lat.length >> 1]!));
      out.latMax.push(round3(lat[lat.length - 1]!));
    } else {
      out.latMin.push(null);
      out.latP50.push(null);
      out.latMax.push(null);
    }
  }
  if (per) out.probes = per;
  return out;
}

const COLUMNS = ["t0", "t1", "rounds", "quiet", "icmp", "tcpLost", "tcpResent", "udp", "icmpLoad", "tcpLostLoad", "tcpResentLoad", "udpLoad", "outages", "latMin", "latP50", "latMax"] as const;

/** A live update: the bins from `patch.firstBin` on replace the old ones, and bins before
 *  `b0` drop out (a view that follows the end moves along). The server only sends a patch
 *  that fits (same k, no gap); anything else stands on its own. */
export function mergeSeries(old: Series, patch: Series, b0: number): Series {
  const start = Math.max(b0, old.firstBin);
  const fits = old.roundsPerBin === patch.roundsPerBin && b0 >= old.firstBin
    && start <= patch.firstBin && patch.firstBin <= old.firstBin + old.t0.length;
  if (!fits) return patch;
  const a = start - old.firstBin, z = patch.firstBin - old.firstBin;
  const out = { ...patch, firstBin: start } as Series;
  for (const c of COLUMNS) {
    (out[c] as (number | null)[]) = [...(old[c] as (number | null)[]).slice(a, z), ...(patch[c] as (number | null)[])];
  }
  if (old.probes && patch.probes) {
    out.probes = patch.probes.map((pb, i) => {
      const o = old.probes![i]!;
      const m = {} as ProbeBins;
      for (const c of PROBE_COLUMNS) (m[c] as (number | null)[]) = [...(o[c] as (number | null)[]).slice(a, z), ...(pb[c] as (number | null)[])];
      return m;
    });
  } else if (patch.probes) {
    return patch; // the old one had no probes: take the patch as it is
  }
  return out;
}

/** What a live update sends, from the plan sent last and the one now (with `shape`: what
 *  changes every bin, e.g. a stream test's window): everything, only the bins from `from` on
 *  (the last one of before may have grown), or nothing. */
export function nextUpdate(
  last: (BinPlan & { shape: string }) | null, now: BinPlan & { shape: string },
): { kind: "series" } | { kind: "patch"; from: number } | null {
  if (!last || now.k !== last.k || now.shape !== last.shape || now.b0 < last.b0) return { kind: "series" };
  if (now.n === last.n && now.b0 === last.b0 && now.b1 === last.b1) return null;
  return { kind: "patch", from: Math.max(now.b0, Math.min(last.b1, now.b1) - 1) };
}
