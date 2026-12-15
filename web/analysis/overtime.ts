// The loss over time of the ISP-side probes, as the TUI's Timeline view and the report's
// "Loss over time" (loss_by_time and loss_blocks in netdiag.py): per hour, and for ping split
// into the regular timers and the random rest.

import type { LoadWindow } from "./model.ts";
import { type Candidate, atTimer, significance } from "./timers.ts";
import type { IspKind } from "./tracker.ts";

/** Loss per wall-clock bucket of `size` s: [bucket start, probe rounds, lost probes (in
 *  rounds), of those per timer]. A round at several timers' moments counts for the first. */
export function lossByTime(losses: [number, number][], start: number, end: number, interval: number, timers: Candidate[], size: number, windows: LoadWindow[], tzMinutes: number): [number, number, number, number[]][] {
  const off = tzMinutes * 60;    // buckets start on the local full hour
  const first = Math.floor((start + off) / size) * size - off;
  const buckets: [number, number, number, number[]][] = [];
  for (let b = first; b < end; b += size) {
    buckets.push([b, Math.max(1, (Math.min(b + size, end) - Math.max(b, start)) / interval), 0, timers.map(() => 0)]);
  }
  for (const [wa, wb] of windows) {     // rounds under a stream test's load don't count
    let a = Math.max(wa, start);
    const b = Math.min(wb, end);
    while (a < b) {
      const i = Math.floor((a - first) / size);
      if (i < 0 || i >= buckets.length) break;
      const e = Math.min(b, first + (i + 1) * size);
      buckets[i]![1] -= (e - a) / interval;
      a = e;
    }
  }
  for (const row of buckets) row[1] = Math.max(1, row[1]);
  for (const [t, share] of losses) {
    const i = Math.floor((t - first) / size);
    if (t < start || i < 0 || i >= buckets.length) continue;
    const row = buckets[i]!;
    row[2] += share;
    const k = timers.findIndex((c) => atTimer(c, t));
    if (k >= 0) row[3][k]! += share;
  }
  return buckets;
}

export interface HourRow {
  label: string;
  /** loss: the total; random / timer: its part; resent / lost: TCP's parts */
  kind: "loss" | "random" | "timer" | "resent" | "lost";
  /** the timer's index among the statistically significant ones (its color) */
  k?: number;
  /** a possibly significant timer (live only) */
  maybe?: boolean;
  /** % of the ISP-side probes in the hour's quiet rounds */
  values: number[];
  /** the same over the whole run */
  total: number;
}

export interface HourTable {
  key: "icmp" | "tcp" | "udp";
  /** hour starts (the first one is the run's start) */
  hours: number[];
  rows: HourRow[];
}

/** Per protocol, the loss per hour; ping split by timer (loss_blocks in netdiag.py). */
export function lossPerHour(isp: Record<IspKind, [number, number][]>, start: number, end: number, interval: number, timers: Candidate[], live: boolean, windows: LoadWindow[], tzMinutes: number, has: { icmp: boolean; tcp: boolean; udp: boolean }): HourTable[] {
  type Bucket = [number, number, number, number[]];
  const sig = timers.filter((c) => significance(c) === 2);
  // live also shows the possibly significant timers (a longer run will tell)
  const shown = timers.filter((c) => significance(c) >= (live ? 1 : 2));
  const by = (l: [number, number][], ts: Candidate[] = []) => lossByTime(l, start, end, interval, ts, 3600, windows, tzMinutes);
  /** a row's % per hour and over the whole run, of the lost probes `lost` picks per bucket */
  const row = (label: string, kind: HourRow["kind"], h: Bucket[], lost: (x: Bucket, i: number) => number, more: Partial<HourRow> = {}): HourRow => {
    let n = 0, rounds = 0;
    const values = h.map((x, i) => {
      const v = lost(x, i);
      n += v;
      rounds += x[1];
      return (100 * v) / x[1];
    });
    return { label, kind, values, total: rounds ? (100 * n) / rounds : 0, ...more };
  };
  const hours = (h: Bucket[]) => h.map((x) => Math.max(x[0], start));
  const timerRows = (h: Bucket[]) => shown.map((c, k): HourRow => {
    const ok = significance(c) === 2;
    return row(`every ${c.period} s`, "timer", h, (x) => x[3][k]!, ok ? { k: sig.indexOf(c) } : { maybe: true });
  });
  const at = (x: Bucket) => x[3].reduce((a, b) => a + b, 0);
  const out: HourTable[] = [];
  if (has.icmp) {
    const h = by(isp.icmp, shown);
    out.push({ key: "icmp", hours: hours(h), rows: [row("loss", "loss", h, (x) => x[2]), row("random", "random", h, (x) => x[2] - at(x)), ...timerRows(h)] });
  }
  if (has.tcp) {
    // a timer's part: the probes lost or resent at its moments; resent and lost: the rest
    const l = by(isp.tcpLost, shown), r = by(isp.tcpResent, shown);
    const rest = shown.length ? ", random" : "";
    out.push({
      key: "tcp", hours: hours(l), rows: [
        row("loss", "loss", l, (x, i) => x[2] + r[i]![2]),
        row("resent" + rest, "resent", r, (x) => x[2] - at(x)),
        row("lost" + rest, "lost", l, (x) => x[2] - at(x)),
        ...timerRows(l.map((x, i): Bucket => [x[0], x[1], x[2] + r[i]![2], x[3].map((v, k) => v + r[i]![3][k]!)])),
      ],
    });
  }
  if (has.udp) {
    const h = by(isp.udp, shown);
    out.push({
      key: "udp", hours: hours(h), rows: shown.length
        ? [row("loss", "loss", h, (x) => x[2]), row("random", "random", h, (x) => x[2] - at(x)), ...timerRows(h)]
        : [row("loss", "loss", h, (x) => x[2])],
    });
  }
  return out;
}
