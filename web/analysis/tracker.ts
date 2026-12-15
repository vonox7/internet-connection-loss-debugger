// The pass over the probe rounds: EventTracker in netdiag.py. Goes through the rounds once,
// in order, and can be continued as a live run grows. It finds
// - the targets that never answer this kind of probe ("silent", Python: dead),
// - loss and latency-spike events, each put in a segment of the path,
// - the real-time view (a call's stream: lost or late, gaps in a row),
// - quiet vs load (stream tests, this Mac's own traffic) per probe group,
// - the send times of rounds with a loss (for the timer search).
// Not ported: the per-minute histograms (Trends, phase 5) and the ISP-side loss over time
// (bins.ts draws that from the rounds directly).

import {
  DNS_PORT, RANK_DEST, RANK_HOP, RANK_ONT, RANK_ROUTER, type TargetJson, isIcmp,
} from "../schema/files.ts";
import { type RunData, RESENT, loadWindows } from "./model.ts";
import { bisectLeft, medianInPlace, pyRound } from "./py.ts";

/** extra delay over a target's median that counts as a latency spike (ms) */
export const SPIKE_MS = 20;
/** this Mac's traffic (down + up, Mbit/s): the levels quiet vs load is also told by */
export const TRAFFIC_LEVELS: [string, number][] = [
  ["traffic < 1 Mbit/s", 1], ["traffic 1–10 Mbit/s", 10],
  ["traffic 10–50 Mbit/s", 50], ["traffic ≥ 50 Mbit/s", Infinity],
];
/** RTTs a target's rolling median is taken over */
const BASE_WINDOW = 2000;

export interface Event {
  kind: "loss" | "spike";
  seg: string;
  first: number;
  last: number;
  rounds: number;
  t: number;
  targets: Set<string>;
  peak: number | null;
  desc: string;
}

/** per probe group: [probes, lost, {ms slower than the quiet median: count}, rounds, rounds
 *  with a loss] */
export type LoadTally = [number, number, Map<number, number>, number, number];

/** IP packet size of one probe and its answer (probe_bytes() in netdiag.py) */
export function probeBytes(t: TargetJson): number {
  return t.port || t.udp ? 60 : (t.size || (t.v6 ? 48 : 20) + 8 + 25);
}

export function probeKbps(d: RunData): number {
  return d.targets.reduce((a, t) => a + probeBytes(t), 0) * 8 / 1000 / d.run.interval;
}

/** Which segment does a set of failing targets in one round point at? classify() */
export function classify(bad: Set<number>, targets: number[], all: TargetJson[]): string {
  const hops = targets.filter((i) => all[i]!.rank < RANK_DEST).sort((a, b) => all[a]!.rank - all[b]!.rank);
  const dests = targets.filter((i) => all[i]!.rank === RANK_DEST);
  const router = hops.find((i) => all[i]!.rank === RANK_ROUTER);
  if (router !== undefined && bad.has(router)) return "local";
  const badDests = dests.filter((i) => bad.has(i));
  if (dests.length && badDests.length === dests.length) {
    let prev = router;
    for (let k = 0; k < hops.length; k++) {
      const h = hops[k]!;
      if (all[h]!.rank === RANK_ROUTER) continue;
      if (hops.slice(k).every((x) => bad.has(x))) return segmentFor(prev === undefined ? -1 : all[prev]!.rank, all[h]!.rank);
      prev = h;
    }
    return segmentFor(prev === undefined ? -1 : all[prev]!.rank, RANK_DEST);
  }
  const badHops = hops.filter((i) => bad.has(i));
  if ((badHops.length && badDests.length) || new Set(badDests.map((i) => all[i]!.addr)).size >= 2) return "partial";
  if (badDests.length) return "onedest";
  return "ratelimit";
}

/** Segment key for the link between two targets on the path (-1 = this Mac). */
export function segmentFor(prevRank: number, nextRank: number): string {
  if (prevRank < 0) return "local";
  if (nextRank >= RANK_DEST) return "upstream";
  if (prevRank === RANK_ONT) return "fiber";
  if (prevRank === RANK_ROUTER) return "wan";
  return "isp";
}

export type IspKind = "icmp" | "tcpLost" | "tcpResent" | "udp";

const isLost = (v: number) => Number.isNaN(v) || v === RESENT;
/** an RTT (not lost, not resent) */
const isRtt = (v: number) => !Number.isNaN(v) && v !== RESENT;

export class Tracker {
  done = 0;
  events: Event[] = [];
  private open: Partial<Record<Event["kind"], Event>> = {};
  /** per target: the last RTTs of quiet rounds, for its rolling median */
  private win: { buf: Float64Array; n: number; at: number }[];
  private scratch = new Float64Array(BASE_WINDOW);
  /** per target: rolling median, NaN = none yet */
  base: Float64Array;
  /** targets that don't answer this kind of probe (indexes) */
  dead = new Set<number>();
  /** send times of rounds with a loss */
  lossT: number[] = [];
  /** per round with a loss, the share of the ISP-side probes (after the home router / ONT)
   *  of each kind lost, for the loss over time (isp_loss in netdiag.py): [t, share] */
  ispLoss: Record<IspKind, [number, number][]> = { icmp: [], tcpLost: [], tcpResent: [], udp: [] };
  lost: number[];
  resent: number[];
  /** probes standing in for a call / game stream: STUN, else the other UDP probes, else ping */
  rtTargets: number[];
  /** per real-time target: [rounds, lost, lost or > 40 ms late, lost or > 80 ms late] */
  rt: Map<number, [number, number, number, number]>;
  /** gaps (lost or > 80 ms late in a row) by length in rounds, and the ones still going on */
  /** per real-time target: per minute (epoch minute) [> 40 ms late, > 80 ms late], for the
   *  Trends (lost ones not included; they're counted from the rounds) */
  rtLate: Map<number, Map<number, [number, number]>>;
  gaps = new Map<number, number>();
  gapRun = new Map<number, number>();
  streamRounds = 0;
  /** {"quiet" / a stream test's load / a traffic level: {probe group: LoadTally}} */
  load = new Map<string, Map<string, LoadTally>>();
  loadRounds = new Map<string, number>();
  loadGroups: [string, number[]][];
  private levelWait: number[] = [];
  private levelAt = 0;
  private main: number[];
  /** main minus dead; null = to be worked out again */
  private alive: number[] | null = null;
  private icmp: boolean[];
  private deadMask: Uint8Array;
  /** the tallies of the load state counted last, in loadGroups order */
  private lastKey = "";
  private lastTallies: LoadTally[] = [];
  private kbps: number;

  constructor(private d: RunData) {
    const T = d.targets;
    const idx = T.map((_, i) => i);
    this.main = idx.filter((i) => !T[i]!.extra);
    this.icmp = T.map(isIcmp);
    this.deadMask = new Uint8Array(T.length);
    this.win = T.map(() => ({ buf: new Float64Array(BASE_WINDOW), n: 0, at: 0 }));
    this.base = new Float64Array(T.length).fill(NaN);
    this.lost = T.map(() => 0);
    this.resent = T.map(() => 0);
    const dests = this.main.filter((i) => T[i]!.rank === RANK_DEST);
    const stun = dests.filter((i) => T[i]!.udp && T[i]!.udp !== DNS_PORT);
    const udp = dests.filter((i) => T[i]!.udp);
    this.rtTargets = stun.length ? stun : udp.length ? udp : dests.filter((i) => isIcmp(T[i]!));
    this.rt = new Map(this.rtTargets.map((i) => [i, [0, 0, 0, 0]]));
    this.rtLate = new Map(this.rtTargets.map((i) => [i, new Map()]));
    const hops = this.main.filter((i) => T[i]!.rank >= RANK_HOP && T[i]!.rank < RANK_DEST && isIcmp(T[i]!));
    let first: number | undefined;
    for (const h of hops) if (first === undefined || T[h]!.rank < T[first]!.rank) first = h;
    const groups: [string, number[]][] = [
      ["home network", this.main.filter((i) => T[i]!.rank <= RANK_ONT && isIcmp(T[i]!))],
      ["ISP first hop", first === undefined ? [] : [first]],
      ["internet", dests.filter((i) => !T[i]!.udp || T[i]!.udp === DNS_PORT)],
      ["calls (STUN)", stun],
    ];
    this.loadGroups = groups.filter(([, m]) => m.length);
    this.kbps = probeKbps(d);
  }

  /** Go through the rounds up to `upto`. live: rounds whose second of traffic isn't measured
   *  yet wait for it (a saved run counts them without a traffic level). */
  update(upto: number, live = false): void {
    const d = this.d, T = d.targets, rtt = d.rtt.map((c) => c.view()), ts = d.t.view();
    // a stream test still running (live, no result yet) loads the line until it ends, however
    // long that takes: its saved end is only a guess, for a run that stops during the test.
    // Ended early, it would count rounds under load as quiet line (as netdiag.py's live run
    // did before: a minute's losses then outnumbered its quiet rounds)
    const windows = live && d.pendingStream
      ? [...d.windows, [d.pendingStream[0], Infinity, d.pendingStream[2]] as typeof d.pendingStream]
      : loadWindows(d);
    const starts = windows.map((w) => w[0]);
    for (let n = this.done; n < upto; n++) {
      if (n === 40 || n === 200 || (n && n % 1000 === 0)) {
        // a device that ignores this probe type would look like a permanent outage
        const w = Math.min(n, 200);
        const silent = new Set<number>();
        for (const i of this.main) {
          let c = 0;
          const col = rtt[i]!;
          for (let r = n - w; r < n; r++) if (Number.isNaN(col[r]!)) c++;
          if (c >= 0.9 * w) silent.add(i);
        }
        // if nothing answered, that's an outage, not devices ignoring the probe type
        if (silent.size < this.main.length) {
          this.dead = silent;
          this.alive = null;
          this.deadMask.fill(0);
          for (const i of silent) this.deadMask[i] = 1;
        }
      }
      const t = ts[n]!;
      // the last window that started at or before t (bisect_right on (t, inf))
      let wi = bisectLeft(starts, t);
      while (wi < starts.length && starts[wi] === t) wi++;
      wi--;
      const loaded = wi >= 0 && t < windows[wi]![1];
      this.streamRounds += loaded ? 1 : 0;
      for (let i = 0; i < T.length; i++) {
        const v = rtt[i]![n]!;
        if (Number.isNaN(v)) this.lost[i]!++;
        else if (v === RESENT) this.resent[i]!++;
      }
      this.tallyLoad(loaded ? windows[wi]![2] : "quiet", n);
      this.levelWait.push(n);
      if (this.alive === null) this.alive = this.main.filter((i) => !this.dead.has(i));
      const alive = this.alive;
      if (loaded) {
        // a gap doesn't run on across a stream test
        for (const [i, len] of this.gapRun) {
          this.gaps.set(len, (this.gaps.get(len) ?? 0) + 1);
          this.gapRun.delete(i);
        }
      } else {
        for (const i of this.rtTargets) {
          if (this.deadMask[i]) continue;
          const v = rtt[i]![n]!, base = this.base[i]!, c = this.rt.get(i)!;
          const none = Number.isNaN(v);
          const late = isRtt(v) && !Number.isNaN(base) ? v - base : 0;
          c[0]++;
          c[1] += none ? 1 : 0;
          c[2] += late > 40 || none ? 1 : 0;
          c[3] += late > 80 || none ? 1 : 0;
          if (late > 40) {
            const per = this.rtLate.get(i)!, b = Math.floor(t / 60);
            let row = per.get(b);
            if (!row) per.set(b, (row = [0, 0]));
            row[0]++;
            if (late > 80) row[1]++;
          }
          if (none || late > 80) this.gapRun.set(i, (this.gapRun.get(i) ?? 0) + 1);
          else {
            const run = this.gapRun.get(i);
            if (run) {
              this.gaps.set(run, (this.gaps.get(run) ?? 0) + 1);
              this.gapRun.delete(i);
            }
          }
        }
      }
      let lost: Set<number> | null = null;
      if (!loaded) for (const i of alive) if (isLost(rtt[i]![n]!)) (lost ??= new Set()).add(i);
      let spiky: Set<number> | null = null;
      for (const i of alive) {
        const v = rtt[i]![n]!;
        if (!isRtt(v)) continue;
        const b = this.base[i]!;
        // same rule as the yellow bars in the dashboard
        if (b && !Number.isNaN(b) && this.icmp[i] && v > b + SPIKE_MS && !loaded) (spiky ??= new Set()).add(i);
        if (!loaded) {
          // the baseline is the unloaded line
          const w = this.win[i]!;
          w.buf[w.at] = v;
          w.at = (w.at + 1) % BASE_WINDOW;
          w.n = Math.min(BASE_WINDOW, w.n + 1);
        }
      }
      if (lost) {
        this.lossT.push(t);
        // ISP side = everything after the home router / ONT
        let icmp = 0, tcp = 0, udp = 0, icmpBad = 0, tcpLost = 0, tcpResent = 0, udpBad = 0;
        for (const i of alive) {
          const x = T[i]!;
          if (x.rank <= RANK_ONT) continue;
          const v = rtt[i]![n]!;
          if (this.icmp[i]) {
            icmp++;
            if (Number.isNaN(v)) icmpBad++;
          } else if (x.port) {
            tcp++;
            if (Number.isNaN(v)) tcpLost++;
            else if (v === RESENT) tcpResent++;
          } else if (x.udp) {
            udp++;
            if (Number.isNaN(v)) udpBad++;
          }
        }
        if (icmpBad) this.ispLoss.icmp.push([t, icmpBad / icmp]);
        if (tcpLost) this.ispLoss.tcpLost.push([t, tcpLost / tcp]);
        if (tcpResent) this.ispLoss.tcpResent.push([t, tcpResent / tcp]);
        if (udpBad) this.ispLoss.udp.push([t, udpBad / udp]);
        this.feed("loss", n, lost, alive);
      }
      if (spiky) this.feed("spike", n, spiky, alive);
      for (let i = 0; i < T.length; i++) {
        const w = this.win[i]!;
        if (w.n >= 20 && (n % 200 === 0 || Number.isNaN(this.base[i]!))) {
          this.scratch.set(w.n === BASE_WINDOW ? w.buf : w.buf.subarray(0, w.n));
          this.base[i] = medianInPlace(this.scratch, w.n);
        }
      }
    }
    // this Mac's traffic is sampled every second: a round counts once its second is in
    const tr = d.traffic;
    while (this.levelAt < this.levelWait.length) {
      const n = this.levelWait[this.levelAt]!;
      const level = this.trafficLevel(ts[n]!);
      if (level === null && live && tr.length && tr[tr.length - 1]!.t <= ts[n]!) break; // not measured yet
      this.levelAt++;
      if (level) this.tallyLoad(level, n);
    }
    if (this.levelAt > 4096) {
      this.levelWait = this.levelWait.slice(this.levelAt);
      this.levelAt = 0;
    }
    this.done = Math.max(this.done, upto);
  }

  /** Count round n for a load state or traffic level (_tally_load). Rounds with a loss decide
   *  whether loss differs: one short outage hits all probes of a round. */
  private tallyLoad(key: string, n: number): void {
    if (key !== this.lastKey) {
      let st = this.load.get(key);
      if (!st) this.load.set(key, (st = new Map()));
      this.lastTallies = this.loadGroups.map(([group]) => {
        let g = st.get(group);
        if (!g) st.set(group, (g = [0, 0, new Map(), 0, 0]));
        return g;
      });
      this.lastKey = key;
    }
    this.loadRounds.set(key, (this.loadRounds.get(key) ?? 0) + 1);
    for (let k = 0; k < this.loadGroups.length; k++) {
      const members = this.loadGroups[k]![1], g = this.lastTallies[k]!;
      const lost0 = g[1];
      for (const i of members) {
        if (this.deadMask[i]) continue;
        const v = this.d.rtt[i]!.data[n]!;
        g[0]++;
        if (isLost(v)) g[1]++;
        else if (!Number.isNaN(this.base[i]!)) {
          const r = pyRound(v - this.base[i]!);
          g[2].set(r, (g[2].get(r) ?? 0) + 1);
        }
      }
      g[3]++;
      if (g[1] > lost0) g[4]++;
    }
  }

  /** This Mac's traffic (down + up, without the probes) in the second around ts, as a level
   *  from TRAFFIC_LEVELS; null if not measured. */
  private trafficLevel(ts: number): string | null {
    const tr = this.d.traffic;
    let lo = 0, hi = tr.length;
    while (lo < hi) {
      const m = (lo + hi) >> 1;
      if (tr[m]!.t < ts) lo = m + 1;
      else hi = m;
    }
    const j = lo;
    if (!(j > 0 && j < tr.length)) return null;
    const a = tr[j - 1]!, b = tr[j]!;
    const mbps = (b.bytesIn - a.bytesIn + b.bytesOut - a.bytesOut) * 8 / 1e6 / Math.max(0.1, b.t - a.t) - 2 * this.kbps / 1000;
    return TRAFFIC_LEVELS.find(([, top]) => mbps < top)![0];
  }

  private feed(kind: Event["kind"], n: number, bad: Set<number>, alive: number[]): void {
    if (!bad.size) return;
    const d = this.d, T = d.targets;
    let ev = this.open[kind];
    const gap = Math.max(1, Math.trunc(0.25 / d.run.interval)); // merge rounds closer than 250 ms
    const seg = classify(bad, alive, T);
    const peak = () => Math.max(...[...bad].map((i) => d.rtt[i]!.data[n]!));
    if (ev && ev.seg === seg && n - ev.last <= gap) {
      ev.last = n;
      ev.rounds++;
      for (const i of bad) ev.targets.add(T[i]!.name);
      if (kind === "spike") ev.peak = Math.max(ev.peak!, peak());
    } else {
      ev = {
        kind, seg, first: n, last: n, rounds: 1, t: d.t.data[n]!,
        targets: new Set([...bad].map((i) => T[i]!.name)), peak: kind === "spike" ? peak() : null, desc: "",
      };
      this.open[kind] = ev;
      this.events.push(ev);
    }
    // just what failed, in path order (targets are sorted by hop)
    ev.desc = T.filter((t) => ev.targets.has(t.name)).map((t) => t.name).join(", ");
  }

  tally(kind: Event["kind"]): Map<string, number> {
    const c = new Map<string, number>();
    for (const e of this.events) if (e.kind === kind) c.set(e.seg, (c.get(e.seg) ?? 0) + 1);
    return c;
  }
}
