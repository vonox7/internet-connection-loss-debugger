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

/** Columns, one entry per bin. Shares are % of the probes in the bin's quiet rounds. */
export interface Series {
  interval: number;
  roundsPerBin: number;
  /** the whole run's time range, for the zoom-out */
  runStart: number;
  runEnd: number;
  /** wall time of the bin's first round, and of the round after its last */
  t0: number[];
  t1: number[];
  /** rounds in the bin, and how many of them were quiet (not during a stream test) */
  rounds: number[];
  quiet: number[];
  /** ISP side (after the home router / ONT), quiet rounds only: average share of the
   *  group's probes lost, % */
  icmp: number[];
  tcpLost: number[];
  tcpResent: number[];
  udp: number[];
  /** quiet rounds where every ISP-side ICMP target lost its probe (a full outage) */
  outages: number[];
  /** the ISP's first router, ms over the bin's answered probes (null: none answered) */
  latMin: (number | null)[];
  latP50: (number | null)[];
  latMax: (number | null)[];
  /** names of what's in it, for labels */
  groups: { icmp: string[]; tcp: string[]; udp: string[]; firstHop: string | null };
}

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
export function loadedMask(d: RunData, n: number): Uint8Array {
  const t = d.t.view();
  const mask = new Uint8Array(n);
  for (const [start, end] of loadWindows(d)) {
    for (let i = lowerBound(t, start, n); i < n && t[i]! < end; i++) mask[i] = 1;
  }
  return mask;
}

const round3 = (x: number) => Math.round(x * 1000) / 1000;

export function series(d: RunData, g: Groups, req: SeriesRequest): Series {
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
  const b0 = Math.floor(r0 / k);
  const b1 = Math.ceil(r1 / k);
  const loaded = loadedMask(d, n);
  const rtt = d.rtt.map((c) => c.view());
  const out: Series = {
    interval: d.run.interval,
    roundsPerBin: k,
    runStart,
    runEnd,
    t0: [], t1: [], rounds: [], quiet: [],
    icmp: [], tcpLost: [], tcpResent: [], udp: [], outages: [],
    latMin: [], latP50: [], latMax: [],
    groups: {
      icmp: g.isp.icmp.map((i) => d.targets[i]!.name),
      tcp: g.isp.tcp.map((i) => d.targets[i]!.name),
      udp: g.isp.udp.map((i) => d.targets[i]!.name),
      firstHop: g.firstHop === null ? null : d.targets[g.firstHop]!.name,
    },
  };
  const lat: number[] = [];
  for (let b = b0; b < b1; b++) {
    const lo = b * k;
    const hi = Math.min(n, lo + k);
    let quiet = 0, icmp = 0, tcpLost = 0, tcpResent = 0, udp = 0, outages = 0;
    lat.length = 0;
    for (let r = lo; r < hi; r++) {
      if (g.firstHop !== null) {
        const v = rtt[g.firstHop]![r]!;
        if (v >= 0) lat.push(v);
      }
      if (loaded[r]) continue;
      quiet++;
      let lostIcmp = 0;
      for (const i of g.isp.icmp) if (Number.isNaN(rtt[i]![r]!)) lostIcmp++;
      if (g.isp.icmp.length) {
        icmp += lostIcmp / g.isp.icmp.length;
        if (lostIcmp === g.isp.icmp.length) outages++;
      }
      if (g.isp.tcp.length) {
        let lost = 0, resent = 0;
        for (const i of g.isp.tcp) {
          const v = rtt[i]![r]!;
          if (Number.isNaN(v)) lost++;
          else if (v === RESENT) resent++;
        }
        tcpLost += lost / g.isp.tcp.length;
        tcpResent += resent / g.isp.tcp.length;
      }
      if (g.isp.udp.length) {
        let lost = 0;
        for (const i of g.isp.udp) if (Number.isNaN(rtt[i]![r]!)) lost++;
        udp += lost / g.isp.udp.length;
      }
    }
    const pct = (x: number) => (quiet ? round3((100 * x) / quiet) : 0);
    out.t0.push(t[lo]!);
    out.t1.push(hi < n ? t[hi]! : t[hi - 1]! + d.run.interval);
    out.rounds.push(hi - lo);
    out.quiet.push(quiet);
    out.icmp.push(pct(icmp));
    out.tcpLost.push(pct(tcpLost));
    out.tcpResent.push(pct(tcpResent));
    out.udp.push(pct(udp));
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
  return out;
}
