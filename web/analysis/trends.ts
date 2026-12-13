// What changed over the run, per minute: trends() and the aggregation of trend_lines() in
// netdiag.py (the Trends views, and the report's trend tables). The per-minute counts come
// straight from the rounds (the quiet ones: rounds under a stream test's load are left out),
// except the real-time lateness, which needs the rolling median of its time (tracker.rtLate).

import { DNS_PORT, RANK_DEST, RANK_ONT, type TargetJson, isIcmp } from "../schema/files.ts";
import { type RunData, RESENT, loadWindows, rounds } from "./model.ts";
import { bisectLeft, mean } from "./py.ts";
import { type Tracker, probeKbps } from "./tracker.ts";
import { KNOWN_HOSTS, testLoss } from "./summary.ts";

export const TREND_S = 60;
const MARKINGS: [string, string][] = [["EF", "voice, top priority"], ["AF41", "video, high priority"], ["CS1", "background, lowest priority"]];
const DIR_ARROW: Record<string, string> = { down: "↓", up: "↑", both: "↕" };

/** per minute: [value, num, den]; num / den (counts) are there where the value is a share */
export type Buckets = Map<number, [number, number | null, number | null]>;
export type TrendPart = "loss" | "tests" | "raw";
export interface TrendGroup { title: string; unit: string; part: TrendPart; rows: [string, Buckets][] }

/** Per target and minute (epoch minute): rounds, lost, resent, resent quickly (by the
 *  server), median RTT (in 0.5 ms steps, like the Python's histogram). Quiet rounds only. */
interface Minute { n: number; lost: number; resent: number; quick: number; p50: number | null }

function perMinute(d: RunData, n: number): { keys: number[]; at: Map<number, Minute>[] } {
  const ts = d.t.view();
  const windows = loadWindows(d);
  // quiet rounds: not inside a stream test's window (the tracker's rule)
  const quiet = new Uint8Array(n).fill(1);
  for (const [a, b] of windows) {
    for (let r = bisectLeft(ts, a, 0, n); r < n && ts[r]! < b; r++) quiet[r] = 0;
  }
  const keySet = new Set<number>();
  const at = d.targets.map(() => new Map<number, Minute>());
  const bins = new Float64Array(n);
  d.targets.forEach((_, i) => {
    const v = d.rtt[i]!.view(), resend = d.resendMs[i]!, out = at[i]!;
    let r = 0;
    while (r < n) {
      const b = Math.floor(ts[r]! / TREND_S);
      const m: Minute = { n: 0, lost: 0, resent: 0, quick: 0, p50: null };
      let k = 0;
      for (; r < n && Math.floor(ts[r]! / TREND_S) === b; r++) {
        if (!quiet[r]) continue;
        const x = v[r]!;
        m.n++;
        if (Number.isNaN(x)) m.lost++;
        else if (x === RESENT) {
          m.resent++;
          if ((resend.get(r) ?? 1000) < 900) m.quick++;
        } else bins[k++] = Math.floor(x * 2);
      }
      if (!m.n) continue;
      if (k) {
        // the first 0.5 ms step where half of the answers are reached
        const s = bins.subarray(0, k).sort();
        m.p50 = s[Math.ceil(k / 2) - 1]! / 2 + 0.25;
      }
      out.set(b, m);
      keySet.add(b);
    }
  });
  return { keys: [...keySet].sort((a, b) => a - b), at };
}

/** trends() in netdiag.py: [(group, unit, part, [(label, {minute: (value, num, den)})])] */
export function trends(d: RunData, tr: Tracker): TrendGroup[] {
  const n = rounds(d);
  if (!n) return [];
  const T = d.targets;
  const { keys, at } = perMinute(d, n);
  if (!keys.length) return [];
  const by = new Map(T.map((t, i) => [t.name, i]));
  const h = (i: number, b: number) => at[i]!.get(b);
  const share = (num: (b: number) => number, den: (b: number) => number): Buckets =>
    new Map(keys.map((b) => {
      const x = num(b), y = den(b);
      return [b, [y ? (100 * x) / y : 0, x, y]];
    }));
  const lost = (i: number) => share((b) => (h(i, b)?.lost ?? 0) + (h(i, b)?.resent ?? 0), (b) => h(i, b)?.n ?? 0);
  const p50 = (i: number): Buckets => {
    const out: Buckets = new Map();
    for (const b of keys) {
      const m = h(i, b);
      if (m && m.p50 !== null) out.set(b, [m.p50, null, null]);
    }
    return out;
  };
  const idx = T.map((_, i) => i);
  const main = idx.filter((i) => !T[i]!.extra && isIcmp(T[i]!) && T[i]!.rank > RANK_ONT);
  const hop = main.find((i) => T[i]!.rank < RANK_DEST);
  const dests = main.filter((i) => T[i]!.rank === RANK_DEST);
  const name = (i: number) => T[i]!.rank === RANK_DEST ? KNOWN_HOSTS[T[i]!.addr] ?? T[i]!.name : `ISP first hop (${T[i]!.name})`;
  const hopAndDests = [...(hop === undefined ? [] : [hop]), ...dests];
  const groups: [string, string, [string, Buckets][]][] = [];
  groups.push(["Loss per destination (each leaves the ISP through another exit)", "%", hopAndDests.map((i) => [name(i), lost(i)])]);
  const tcp = idx.filter((i) => T[i]!.port && !T[i]!.extra && T[i]!.rank === RANK_DEST);
  const sum = (ts: number[], f: (m: Minute) => number) => (b: number) => ts.reduce((a, i) => a + (h(i, b) ? f(h(i, b)!) : 0), 0);
  if (tcp.length) {
    groups.push(["TCP to the destinations", "%", [
      ["resent (TCP recovered it)", share(sum(tcp, (m) => m.resent), sum(tcp, (m) => m.n))],
      ["lost (even after a resend)", share(sum(tcp, (m) => m.lost), sum(tcp, (m) => m.n))],
    ]]);
  }
  const udp = idx.filter((i) => T[i]!.udp && !T[i]!.extra && T[i]!.rank === RANK_DEST);
  if (udp.length) {
    groups.push(["UDP per destination (video calls, games)", "%", udp.map((i) => [
      T[i]!.label || (KNOWN_HOSTS[T[i]!.addr] ?? T[i]!.name) + (T[i]!.udp === DNS_PORT ? " DNS" : ""), lost(i)])]);
  }
  groups.push(["Latency, median", "ms", hopAndDests.map((i) => [name(i), p50(i)])]);
  const quick = tcp.filter((i) => [...at[i]!.values()].reduce((a, m) => a + m.quick, 0) >= 3);
  if (quick.length) {
    groups.push([`Direction (${quick.map((i) => KNOWN_HOSTS[T[i]!.addr] ?? T[i]!.name).join(", ")}: server resends quickly)`, "%", [
      ["ISP → you", share(sum(quick, (m) => m.quick), sum(quick, (m) => m.n))],
      ["you → ISP", share(sum(quick, (m) => m.resent - m.quick), sum(quick, (m) => m.n))],
    ]]);
  }
  let rows: [string, Buckets][] = [];
  for (const i of main) {
    const big = by.get(`${T[i]!.name}·1400B`);
    if (big !== undefined) rows.push([`${name(i)}, small`, lost(i)], [`${name(i)}, 1400 bytes`, lost(big)]);
  }
  if (rows.length) groups.push(["Packet size", "%", rows]);
  if (hop !== undefined && by.has(`${T[hop]!.name}·EF`)) {
    groups.push(["Priority marking (ISP first hop)", "%", [["unmarked", lost(hop)], ...MARKINGS
      .filter(([m]) => by.has(`${T[hop]!.name}·${m}`))
      .map(([m, what]): [string, Buckets] => [`${m}: ${what}`, lost(by.get(`${T[hop]!.name}·${m}`)!)])]]);
  }
  rows = [];
  for (const [a, b] of [[hop, by.get("v6-isp")], [by.get("1.1.1.1"), by.get("v6-cloudflare")], [by.get("8.8.8.8"), by.get("v6-google")]]) {
    if (a !== undefined && b !== undefined) rows.push([`${name(a)}, IPv4`, lost(a)], [`${name(a)}, IPv6`, lost(b)]);
  }
  if (rows.length) groups.push(["IPv4 vs IPv6", "%", rows]);

  /** {minute: value of the samples in it}, from (time, ...) samples */
  const perBucket = <S extends [number, ...unknown[]]>(samples: S[], value: (v: S[]) => number): Buckets => {
    const out = new Map<number, S[]>();
    for (const x of samples) {
      const b = Math.floor(x[0] / TREND_S);
      out.set(b, [...(out.get(b) ?? []), x]);
    }
    return new Map([...out].map(([b, v]) => [b, [value(v), null, null]]));
  };
  const rt = tr.rtTargets.filter((i) => !tr.dead.has(i));
  if (rt.length) {
    const late = (k: 0 | 1) => (b: number) => rt.reduce((a, i) => a + (h(i, b)?.lost ?? 0) + (tr.rtLate.get(i)!.get(b)?.[k] ?? 0), 0);
    groups.push(["Real-time view (calls, games)", "%", [
      ["lost or > 40 ms late", share(late(0), sum(rt, (m) => m.n))],
      ["lost or > 80 ms late", share(late(1), sum(rt, (m) => m.n))],
    ]]);
  }
  const ok = d.streams.filter((r) => !r.error);
  if (ok.length) {
    const key = (r: (typeof ok)[number]) => `${r.dir || "down"} ${String(Number(r.rate_mbps.toPrecision(6)))} Mbit/s`;
    const order = (k: string) => [k.split(" ")[0] !== "down" ? 1 : 0, k.split(" ")[0] !== "up" ? 1 : 0, Number(k.split(" ")[1])];
    const loads = [...new Set(ok.map(key))].sort((a, b) => {
      const x = order(a), y = order(b);
      return x[0]! - y[0]! || x[1]! - y[1]! || x[2]! - y[2]!;
    });
    groups.push(["UDP stream tests, lost", "%", loads.map((k) => [`${DIR_ARROW[k.split(" ")[0]!]} ${k}`,
      perBucket(ok.filter((r) => key(r) === k).map((r): [number, number] => [r.start, testLoss(r) ?? 0]), (v) => mean(v.map((x) => x[1])))])]);
  }
  const tf = d.traffic;
  if (tf.length > 2) {
    const own = probeKbps(d);
    const rate = (dir: "bytesIn" | "bytesOut") => perBucket(
      tf.slice(1).map((b, k): [number, number, number] => [b.t, b[dir] - tf[k]![dir], b.t - tf[k]!.t]),
      (v) => Math.max(0, v.reduce((a, x) => a + x[1], 0) * 8 / 1000 / Math.max(1, v.reduce((a, x) => a + x[2], 0)) - own));
    groups.push(["Your own traffic (without the probes')", "kbit/s", [["down", rate("bytesIn")], ["up", rate("bytesOut")]]]);
  }
  const changes = d.ttlChanges.flatMap((cs) => cs.map(([w]): [number] => [w]));
  const routes: Buckets = new Map(keys.map((b) => [b, [0, null, null]]));
  for (const [b, v] of perBucket(changes, (v) => v.length)) routes.set(b, v);
  groups.push(["Routes", "", [["TTL changes", routes]]]);
  const q = [...d.quality.values()].sort((a, b) => a[0] - b[0]);
  if (q.length) {
    groups.push(["Measurement", "ms", [["worst read delay", perBucket(
      q.filter(([m]) => m).map(([m, , read]): [number, number] => [m + 30, read]), (v) => Math.max(...v.map((x) => x[1])))]]]);
  }
  if (d.clockChecks.length) {
    groups.push(["Mac clock", "ms", [["off from time.apple.com", perBucket(d.clockChecks, (v) => mean(v.map((x) => x[1])) * 1000)]]]);
  }
  const lossTitles = ["Loss per destination", "TCP to the destinations", "UDP per destination", "Latency", "Direction", "Real-time view", "UDP stream tests"];
  return groups
    .map(([title, unit, rows]) => ({ title, unit, rows: rows.filter(([, v]) => v.size) }))
    .filter((g) => g.rows.length)
    .map((g) => ({
      ...g,
      part: lossTitles.some((x) => g.title.startsWith(x)) ? "loss" as const : ["Routes", "Measurement", "Mac clock"].includes(g.title) ? "raw" as const : "tests" as const,
    }));
}

// ---------------------------------------------------------------- the charts' time slots

export interface TrendSeries {
  label: string;
  /** value per slot (null: no data in it) */
  values: (number | null)[];
  mean: number | null;
  /** the middle 80 % of the slot values */
  lo: number | null;
  hi: number | null;
  /** the first and the last hour (or quarter of a shorter run); null if too short */
  start: number | null;
  end: number | null;
}

export interface TrendChart {
  title: string;
  unit: string;
  part: TrendPart;
  /** minutes per slot */
  k: number;
  /** wall time (s) each slot starts at */
  slots: number[];
  /** highest mean first */
  series: TrendSeries[];
}

/** The slots, means and start / end of trend_lines() in netdiag.py. `tzMinutes`: the local
 *  time's offset (slots start on the local clock); `width`: characters for the chart there
 *  (what decides the slot size). */
export function trendCharts(groups: TrendGroup[], tzMinutes: number, width = 110): TrendChart[] {
  const keys = [...new Set(groups.flatMap((g) => g.rows.flatMap(([, v]) => [...v.keys()])))].sort((a, b) => a - b);
  if (!keys.length) return [];
  const span = keys.length >= 120 ? 60 : Math.max(1, Math.trunc(keys.length / 4));
  const first = keys.slice(0, span), last = keys.slice(-span);
  const short = keys.length < 8;
  const agg = (vals: Buckets, bs: number[]): number | null => {
    const got = bs.map((b) => vals.get(b)).filter((g) => g !== undefined);
    if (!got.length) return null;
    if (got[0]![2] !== null) {
      const num = got.reduce((a, g) => a + g[1]!, 0), den = got.reduce((a, g) => a + g[2]!, 0);
      return den ? (100 * num) / den : 0;
    }
    return mean(got.map((g) => g[0]));
  };
  const k = [1, 2, 5, 10, 20, 30, 60, 120, 180, 360].find((k) => (k >= 10 || keys.length < 60) && Math.trunc(keys.length / k) + 2 <= width) ?? 720;
  // slots of k local minutes
  const slots: number[][] = [];
  for (const b of keys) {
    const s = Math.floor((b + tzMinutes) / k);
    const lastSlot = slots[slots.length - 1];
    if (lastSlot && Math.floor((lastSlot[0]! + tzMinutes) / k) === s) lastSlot.push(b);
    else slots.push([b]);
  }
  return groups.map((g) => {
    const series = g.rows
      .map(([label, v]): TrendSeries => {
        const values = slots.map((sl) => agg(v, sl));
        const spread = values.filter((x): x is number => x !== null).sort((a, b) => a - b);
        return {
          label, values, mean: agg(v, keys),
          lo: spread.length >= 3 ? spread[Math.trunc(spread.length / 10)]! : null,
          hi: spread.length >= 3 ? spread[Math.trunc((spread.length - 1) * 9 / 10)]! : null,
          start: short ? null : agg(v, first), end: short ? null : agg(v, last),
        };
      })
      .map((s, i) => [s, i] as const)
      .sort((a, b) => -(a[0].mean ?? 0) + (b[0].mean ?? 0) || a[1] - b[1])
      .map(([s]) => s);
    return { title: g.title, unit: g.unit, part: g.part, k, slots: slots.map((sl) => sl[0]! * TREND_S), series };
  });
}
