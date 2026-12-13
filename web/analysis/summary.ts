// The whole analysis of a run, as summary.json and events.json: what `report` in netdiag.py
// writes (write_summaries, localize, comparisons). Pure: RunData in, JSON-ready objects out.

import {
  DNS_PORT, type EventJson, RANK_DEST, RANK_HOP, RUN_VERSION, type StreamFields, type SummaryJson, type TargetJson, isIcmp,
} from "../schema/files.ts";
import { type RunData, RESENT, loadWindows, rounds } from "./model.ts";
import { clock, differs, fixed, g, hm, median, medianInPlace, pyRound, signed, binomTail } from "./py.ts";
import { type Event, Tracker, probeKbps, segmentFor } from "./tracker.ts";
import { type Candidate, type Periodic, cycleOffset, scanTimers, significance } from "./timers.ts";

export const KNOWN_HOSTS: Record<string, string> = {
  "1.1.1.1": "Cloudflare", "8.8.8.8": "Google", "208.67.222.222": "OpenDNS",
  "185.15.58.224": "Wikipedia", "9.9.9.9": "Quad9",
};
const DIR_ARROW: Record<string, string> = { down: "↓", up: "↑", both: "↕" };
const GLITCH_PCT = 5;
const STREAM_FIELDS = [
  "start", "end", "server", "addr", "rate_mbps", "secs", "packets", "lost", "loss_pct", "jitter_ms",
  "worst_100ms_pct", "glitches", "error", "dir", "got_mbps", "up_packets", "up_lost", "up_loss_pct",
  "up_jitter_ms", "up_got_mbps",
] as const;

export function probeLabel(t: TargetJson): string {
  const kind = t.port ? `tcp:${t.port}` : t.udp ? `udp:${t.udp}` : t.v6 ? "icmpv6" : "icmp";
  return kind + (t.size ? `, ${t.size} bytes` : "") + (t.tos ? `, TOS 0x${t.tos.toString(16).padStart(2, "0")}` : "");
}

/** analyze_series(), the parts summary.json and the verdict use */
export interface TargetStats {
  sent: number;
  lost: number;
  resent: number;
  lossPct: number;
  p50: number | null;
  /** rounds lost (no answer or resent) */
  lostRounds: Int32Array;
}

export function targetStats(d: RunData, i: number, n: number, buf = new Float64Array(n)): TargetStats {
  const v = d.rtt[i]!.view();
  const lostRounds: number[] = [];
  let resent = 0, k = 0;
  for (let r = 0; r < n; r++) {
    const x = v[r]!;
    if (Number.isNaN(x)) lostRounds.push(r);
    else if (x === RESENT) {
      resent++;
      lostRounds.push(r);
    } else buf[k++] = x;
  }
  return {
    sent: n, lost: lostRounds.length, resent, lossPct: n ? (100 * lostRounds.length) / n : 0,
    p50: k ? medianInPlace(buf, k) : null, lostRounds: Int32Array.from(lostRounds),
  };
}

export interface Verdict { from: string; to: string; loss_before: number; loss_after: number; segment: string }

/** Where the loss rate steps up and stays up for everything behind it (segment_by_rate). */
export function segmentByRate(targets: TargetJson[], lossPct: Map<string, number>, n: number, minStep = 0.2, minPackets = 8): [string, string, number, number, string] | null {
  minStep = n ? Math.max(minStep, (100 * minPackets) / n) : 100;
  const L = (t: TargetJson) => lossPct.get(t.name)!;
  const silent = targets.filter((t) => L(t) >= 90).map((t) => t.rank);
  const live = targets.filter((t) => L(t) < 90);
  const hops = live.filter((t) => t.rank < RANK_DEST)
    .sort((a, b) => a.rank - b.rank || Number(!a.port) - Number(!b.port));
  const dests = live.filter((t) => t.rank === RANK_DEST);
  const chain: [string, number, number][] = hops.map((t) => [t.name, t.rank, L(t)]);
  if (dests.length) chain.push(["internet", RANK_DEST, median(dests.map(L))]);
  let [prevName, prevRank, prevLoss] = ["you", -1, 0];
  for (let k = 0; k < chain.length; k++) {
    const [name, rank, l] = chain[k]!;
    if (l - prevLoss >= minStep && chain.slice(k).every(([, , x]) => x >= 0.5 * l)) {
      if (silent.some((r) => prevRank < r && r < rank)) return [prevName, name, prevLoss, l, "unclear"];
      return [prevName, name, prevLoss, l, segmentFor(prevRank, rank)];
    }
    [prevName, prevRank, prevLoss] = [name, rank, l];
  }
  return null;
}

// ---------------------------------------------------------------- comparisons (Tests tab)

function gapBuckets(interval: number): [string, number, number][] {
  const ms = interval * 1000;
  const a = Math.max(1, Math.floor(160 / ms)), b = Math.max(1, Math.floor(460 / ms));
  const span = (lo: number, hi: number) => lo === hi ? `${fixed(lo * ms, 0)} ms` : `${fixed(lo * ms, 0)}–${fixed(hi * ms, 0)} ms`;
  return [[span(1, 1), 1, 1], [span(2, a), 2, a], [span(a + 1, b), a + 1, b], [`≥ ${fixed((b + 1) * ms, 0)} ms`, b + 1, Infinity]];
}

function realtimeText(d: RunData, tr: Tracker): string | null {
  const alive = tr.rtTargets.filter((i) => !tr.dead.has(i));
  const c = alive.map((i) => tr.rt.get(i)!);
  const n = c.reduce((a, x) => a + x[0], 0);
  if (!n) return null;
  const pc = (k: number) => `${fixed((100 * c.reduce((a, x) => a + x[k]!, 0)) / n, 2)}%`;
  const iv = d.run.interval;
  const gaps = new Map(tr.gaps);
  for (const v of tr.gapRun.values()) if (v) gaps.set(v, (gaps.get(v) ?? 0) + 1);
  const parts = gapBuckets(iv).map(([label, lo, hi]) => {
    let s = 0;
    for (const [k, v] of gaps) if (lo <= k && k <= hi) s += v;
    return `${s}× ${label}`;
  });
  const hours = (n / c.length) * iv / 3600;
  let freezes = 0;
  for (const [k, v] of gaps) if (k * iv >= 0.1) freezes += v;
  const T = d.targets;
  const names = alive.map((i) => T[i]!.label || KNOWN_HOSTS[T[i]!.addr] || T[i]!.name).join(", ");
  return `${names}: lost ${pc(1)} · lost or > 40 ms late ${pc(2)} (game streaming) · lost or `
    + `> 80 ms late ${pc(3)} (video call) · gaps (lost or > 80 ms late in a row): ` + parts.join(", ")
    + (gaps.size ? `, longest ${fixed(Math.max(...gaps.keys()) * iv * 1000, 0)} ms` : "")
    + (hours >= 0.1 ? ` · gaps of 100 ms or more (a visible freeze): ${fixed(freezes / hours, 1)} per hour` : "");
}

/** A stream test's loss in %, both directions together; null if it didn't run. */
export function testLoss(r: StreamFields): number | null {
  if (r.error) return null;
  const lost = (r.lost || 0) + (r.up_lost || 0), sent = (r.packets || 0) + (r.up_packets || 0);
  return sent ? (100 * lost) / sent : null;
}

const streamKey = (r: StreamFields) => `${r.dir || "down"} ${g(r.rate_mbps)} Mbit/s`;

function streamText(d: RunData, live: boolean): string | null {
  const tests = d.streams;
  if (!tests.length) return live && d.pendingStream ? "running the first test" : null;
  const ok = tests.filter((r) => !r.error);
  const failed = tests.length - ok.length;
  if (!ok.length) return `no server ran a test (${failed} tried; last: ${tests[tests.length - 1]!.error})`;
  const by = new Map<string, StreamFields[]>();
  for (const r of ok) by.set(streamKey(r), [...(by.get(streamKey(r)) ?? []), r]);
  const parts: string[] = [];
  for (const [key, rs] of by) {
    // Python's max() with None losses (an empty test) compares them as the smallest
    const loss = rs.map((r) => testLoss(r) ?? -Infinity);
    let worst = rs[0]!;
    for (const r of rs) if ((testLoss(r) ?? -Infinity) > (testLoss(worst) ?? -Infinity)) worst = r;
    const down = rs.filter((r) => r.packets);
    const glitches = down.reduce((a, r) => a + (r.glitches || 0), 0);
    const secs = down.reduce((a, r) => a + r.secs, 0);
    const slow = rs.filter((r) => [r.got_mbps, r.up_got_mbps].some((x) => x != null && x < 0.9 * r.rate_mbps));
    parts.push(`${DIR_ARROW[rs[0]!.dir ?? "down"]} ${key}: ${rs.length}× lost median `
      + `${fixed(median(loss), 2)}%, worst ${fixed(testLoss(worst)!, 2)}% at ${hm(worst.start)}`
      + (secs ? `, glitches ${fixed((3600 * glitches) / secs, 0)} per hour` : "")
      + (slow.length ? `, ${slow.length}× didn't reach the rate (the line or the server is slower)` : ""));
  }
  return parts.join(" · ") + ` (glitch: 100 ms of the downstream that lost ≥ ${GLITCH_PCT}%)`
    + (failed ? ` · ${failed} found no free server` : "");
}

/** Did a probe group lose clearly more under a load than quiet (more_loss)? */
export function moreLoss(gr: number[] | undefined, q: number[] | undefined, tests: number): boolean {
  if (!gr || !q || !gr[3] || !q[3]) return false;
  const p = (q[4]! + 1) / (q[3]! + 2);
  return gr[4]! / gr[3]! > p && binomTail(gr[3]!, gr[4]!, p) * tests < 0.01;
}

function loadText(tr: Tracker): string | null {
  const quiet = tr.load.get("quiet");
  if (!quiet) return null;
  const loads = [...tr.load].filter(([k]) => k !== "quiet" && !k.startsWith("traffic"));
  if (!loads.length) return null;
  const tests = Math.max(1, (tr.load.size - 1) * tr.loadGroups.length);
  const out: string[] = [];
  for (const [gname] of tr.loadGroups) {
    const q = quiet.get(gname);
    if (!q || !q[0]) continue;
    const worse = loads.filter(([, st]) => moreLoss(st.get(gname) as number[] | undefined, q as unknown as number[], tests)).map(([k]) => k);
    const lat: string[] = [];
    for (const [k, st] of loads) {
      const c = st.get(gname)?.[2] ?? new Map<number, number>();
      let n = 0;
      for (const v of c.values()) n += v;
      if (!n) continue;
      let acc = 0;
      for (const v of [...c.keys()].sort((a, b) => a - b)) {
        acc += c.get(v)!;
        if (acc >= n / 2) {
          if (v >= 10) lat.push(`${k} +${v} ms`);
          break;
        }
      }
    }
    let text = `${gname}: ` + (worse.length ? `clearly more loss under ${worse.join(", ")}` : "no clear difference in loss");
    if (lat.length) text += `; answers slower under load (bufferbloat): ${lat.join(", ")}`;
    out.push(text);
  }
  return out.join(" · ");
}

function comparisons(d: RunData, tr: Tracker, live: boolean): [string, string][] {
  const done = tr.done;
  if (!done) return [];
  const T = d.targets;
  const by = new Map(T.map((t, i) => [t.name, i]));
  const lost = (i: number) => tr.lost[i]! + tr.resent[i]!;
  const pc = (i: number) => `${fixed((100 * lost(i)) / done, 2)}%`;
  const out: [string, string][] = [];

  // direction: a server that resends its SYN-ACK faster than macOS resends the SYN
  T.forEach((t, i) => {
    if (!t.port || t.extra) return;
    const ms = [...d.resendMs[i]!.values()];
    const fast = ms.filter((x) => x < 900).length, slow = ms.length - fast;
    if (fast >= 3) {
      out.push(["Direction", `${t.name}: ISP → you ${fixed((100 * fast) / done, 2)}%, you → ISP `
        + `${fixed((100 * slow) / done, 2)}% (the server resends its lost reply after `
        + "~0.3 s, macOS a lost request after ~1 s)"]);
    }
  });
  if (!out.some((o) => o[0] === "Direction") && T.some((t) => t.port)) {
    out.push(["Direction", "unknown: no server here resent faster than macOS yet"]);
  }

  const pairs = (topic: string, base: number | undefined, variants: [string, number | undefined][], same: string, diff: string) => {
    if (base === undefined || !variants.length) return;
    const rows = variants.filter((v): v is [string, number] => v[1] !== undefined);
    const verdict = rows.filter(([, i]) => differs(lost(base), done, lost(i), done)).map(([name]) => name);
    const text = `${T[base]!.name}: ` + rows.map(([name, i]) => `${name} ${pc(i)}`).join(" · ");
    out.push([topic, text + `  → ${verdict.length ? `${diff}: ${verdict.join(", ")}` : `no clear difference so far: ${same}`}`]);
  };
  T.forEach((t, i) => {
    const big = by.get(`${t.name}·1400B`);
    if (big !== undefined) {
      pairs("Packet size", i, [["small", i], ["1400 B", big]],
        "points to a queue (overload), not to bit errors",
        "big packets differ (bit errors on a line hit big packets more)");
    }
    const marks: [string, number | undefined][] = ["EF", "AF41", "CS1"].map((m) => [m, by.get(`${t.name}·${m}`)]);
    if (marks.some(([, v]) => v !== undefined)) {
      pairs("Priority marking", i, [["none", i], ...marks], "all markings treated alike", "treated differently");
    }
  });
  T.forEach((t, i) => {
    if (isIcmp(t) && !t.extra && t.rank === RANK_DEST) {
      const tcp = T.findIndex((x) => x.port && x.addr === t.addr && !x.extra);
      const udp = T.findIndex((x) => x.udp && x.addr === t.addr && !x.extra);
      if (udp >= 0) {
        pairs("Protocol", i, [["ICMP", i], ...(tcp >= 0 ? [["TCP", tcp] as [string, number]] : []), ["UDP", udp]],
          "UDP is treated like the rest", "the protocols are treated differently");
      }
    }
  });
  const rt = realtimeText(d, tr);
  if (rt) out.push(["Real-time", rt]);
  const st = streamText(d, live);
  if (st) out.push(["Stream test", st]);
  const lt = loadText(tr);
  if (lt) out.push(["Quiet vs load", lt]);
  const firstHop = T.find((t) => RANK_HOP <= t.rank && t.rank < RANK_DEST && isIcmp(t) && !t.extra)?.name;
  for (const [a, b] of [[firstHop, "v6-isp"], ["1.1.1.1", "v6-cloudflare"], ["8.8.8.8", "v6-google"]] as const) {
    const t4 = a === undefined ? undefined : by.get(a), t6 = by.get(b);
    if (t4 !== undefined && t6 !== undefined) {
      pairs("IPv4 vs IPv6", t4, [["IPv4", t4], ["IPv6", t6]], "not caused by the IPv4 NAT", "IPv4 and IPv6 differ");
    }
  }

  // this Mac's own traffic: was the line idle when packets got lost?
  const tf = d.traffic;
  if (tf.length > 2) {
    const own = probeKbps(d);
    const rates: [number, number][] = tf.slice(1).map((b, k) => {
      const a = tf[k]!;
      return [b.t, Math.max(0, (b.bytesIn - a.bytesIn + b.bytesOut - a.bytesOut) * 8 / 1000 / Math.max(0.1, b.t - a.t) - 2 * own)];
    });
    const first = tf[0]!, last = tf[tf.length - 1]!;
    const secs = Math.max(1, last.t - first.t);
    const down = Math.max(0, (last.bytesIn - first.bytesIn) * 8 / 1000 / secs - own);
    const up = Math.max(0, (last.bytesOut - first.bytesOut) * 8 / 1000 / secs - own);
    let busyS = 0, idleS = 0, busyL = 0, idleL = 0, j = 0;
    const lt2 = tr.lossT;
    const starts: [number, number][] = [[first.t, 0], ...rates];
    for (let k = 0; k < rates.length; k++) {
      const t0 = starts[k]![0], [t1, rate] = rates[k]!;
      while (j < lt2.length && lt2[j]! < t0) j++;
      let e = j;
      while (e < lt2.length && lt2[e]! < t1) e++;
      if (rate > 1000) { busyS += t1 - t0; busyL += e - j; } else { idleS += t1 - t0; idleL += e - j; }
      j = e;
    }
    const iv = d.run.interval;
    const part = (l: number, sec: number) => (sec >= 60 ? `${fixed((100 * l * iv) / sec, 2)}%` : "- (under 1 min)");
    out.push(["Your own traffic", `average ${fixed(down, 0)} kbit/s down, ${fixed(up, 0)} kbit/s up `
      + `(without the probes' ${fixed(own, 0)}) · `
      + `rounds with a loss while it was quiet ${part(idleL, idleS)}, while busy `
      + `(> 1 Mbit/s, ${fixed(busyS / 60, 0)} min) ${part(busyL, busyS)}`]);
  }

  const changes = d.ttlChanges.flatMap((cs, i) => cs.map(([w]) => [i, w] as const));
  let lastChange: readonly [number, number] | undefined;
  for (const c of changes) if (!lastChange || c[1] > lastChange[1]) lastChange = c;
  out.push(["Routes", `${changes.length} TTL changes` + (lastChange ? ` (last: ${T[lastChange[0]]!.name} at ${clock(lastChange[1])})` : "")
    + " (the reply's TTL counts the routers on the way: a change = a new route)"]);
  const order = ["Real-time", "Quiet vs load", "Stream test", "Direction", "Protocol", "Packet size", "Priority marking", "IPv4 vs IPv6"];
  const rank = (topic: string) => (order.includes(topic) ? order.indexOf(topic) : order.length);
  out.sort((a, b) => rank(a[0]) - rank(b[0]));
  const cc = d.clockChecks;
  if (cc.length) {
    const offs = [cc[0]!, cc[cc.length - 1]!].map(([, o, u]) => `${signed(o * 1000, 0)} ms (±${fixed(u * 1000, 0)})`);
    const worst = Math.max(...cc.map(([, o]) => Math.abs(o)));
    out.push(["Mac clock", `off from time.apple.com by ${offs[0]} at the start`
      + (cc.length > 1 ? `, ${offs[1]} at the end` : "")
      + (cc.length > 2 ? `, between ${signed(Math.min(...cc.map((c) => c[1])) * 1000, 0)} and `
        + `${signed(Math.max(...cc.map((c) => c[1])) * 1000, 0)} ms in all ${cc.length} checks` : "")
      + (worst < 0.05 ? ": timer moments and their drift are measured right" : ": off by more than 50 ms, timer moments are shifted by that much")]);
  }
  const q = [...d.quality.values()];
  if (q.length) {
    out.push(["Measurement", `worst send delay ${fixed(Math.max(...q.map((r) => r[1])), 0)} ms, worst read `
      + `delay ${fixed(Math.max(...q.map((r) => r[2])), 0)} ms, ${q.reduce((a, r) => a + r[3], 0)} replies read `
      + "too late (the Mac kept up if these stay small)"]);
  }
  return out;
}

// ---------------------------------------------------------------- the whole analysis

export interface Analysis {
  tracker: Tracker;
  stats: TargetStats[];
  summary: SummaryJson & Record<string, unknown>;
  events: EventJson[];
  timers: Candidate[];
  periodic: Periodic | null;
}

export function eventJson(e: Event): EventJson {
  return { ...e, targets: [...e.targets].sort() };
}

/** Analyze a run (all its rounds) the way `report` does. live: the run is still going (a
 *  Tracker already gone through the rounds can be passed in). */
export function analyze(d: RunData, { tracker, live = false }: { tracker?: Tracker; live?: boolean } = {}): Analysis | null {
  const n = rounds(d);
  if (n < 1) return null;
  const tr = tracker ?? new Tracker(d);
  if (tr.done < n) tr.update(n, live);
  const T = d.targets;
  const ts = d.t.view();
  const buf = new Float64Array(n);
  const stats = T.map((_, i) => targetStats(d, i, n, buf));
  const first = ts[0]!, last = ts[n - 1]!;
  const windows = loadWindows(d);

  const scan = scanTimers(tr.lossT, first, last, d.run.interval, windows);
  const timers = scan.timers.filter((c) => significance(c) === 2);
  const main = T.map((t, i) => [t, i] as const).filter(([t]) => !t.extra);

  // verdict: where the loss rate steps up (localize)
  const lossPct = new Map(T.map((t, i) => [t.name, stats[i]!.lossPct]));
  const seg = segmentByRate(main.map(([t]) => t), lossPct, Math.max(...stats.map((s) => s.sent)));
  const verdict: Verdict | null = seg && {
    from: seg[0], to: seg[1], loss_before: pyRound(seg[2], 3), loss_after: pyRound(seg[3], 3), segment: seg[4],
  };
  const dests = main.filter(([t]) => t.rank === RANK_DEST);
  let shared: Record<string, unknown> | undefined;
  if (dests.length >= 2) {
    const [a, b] = [stats[dests[0]![1]]!, stats[dests[1]![1]]!];
    const inA = new Set(a.lostRounds);
    let both = 0;
    for (const r of b.lostRounds) if (inA.has(r)) both++;
    const expected = a.sent ? (a.lost * b.lost) / a.sent : 0;
    shared = { a: dests[0]![0].name, b: dests[1]![0].name, both, expected: pyRound(expected, 2) };
  }

  const periodic = scan.periodic;
  if (periodic) {
    const P = periodic.period, w = periodic.window / 2;
    const alive = main.filter(([, i]) => !tr.dead.has(i)).map(([, i]) => i)
      .sort((x, y) => T[x]!.rank - T[y]!.rank || (T[x]!.port || 0) - (T[y]!.port || 0));
    const inWin: number[] = [];
    for (let r = 0; r < n; r++) if (Math.abs(cycleOffset(ts[r]!, periodic.phase, P)) <= w) inWin.push(r);
    const hit = alive.find((i) => inWin.some((r) => {
      const v = d.rtt[i]!.data[r]!;
      return Number.isNaN(v) || v === RESENT;
    }));
    periodic.first_hit = hit === undefined ? null : T[hit]!.name;
  }

  const sum = (k: 0 | 1 | 2 | 3) => [...tr.rt.values()].reduce((a, c) => a + c[k], 0);
  const summary: SummaryJson & Record<string, unknown> = {
    start: first, end: last, rounds: n, interval: d.run.interval, link: d.run.link, setup: d.run.setup,
    targets: T.map((t, i) => {
      const s = stats[i]!;
      return {
        name: t.name, addr: t.addr, hop: t.hop ?? null, probe: probeLabel(t), rank: t.rank, sent: s.sent, lost: s.lost,
        loss_pct: pyRound(s.lossPct, 3), resent: s.resent, p50: s.p50 === null ? null : pyRound(s.p50, 2),
        silent: tr.dead.has(i), extra: !!t.extra,
      };
    }),
    verdict, shared: shared ?? null, periodic, comparisons: comparisons(d, tr, live),
    version: RUN_VERSION, slept: d.sleep ? [d.sleep.asleep, d.sleep.awake] : null, misread: d.misread.length,
    timers: timers.map((c) => ({ period: c.period, phase: pyRound(c.phase, 3), hits: c.hits, cycles: c.cycles })),
    clock: d.clockChecks,
    stream: d.streams.map((s) => Object.fromEntries(STREAM_FIELDS.map((k) => [k, s[k] ?? null])) as unknown as StreamFields),
    load: Object.fromEntries([...tr.load].map(([k, st]) => [k, Object.fromEntries([...st].map(([gn, v]) => [gn, [v[0], v[1], v[3], v[4]]]))])),
    realtime: {
      targets: tr.rtTargets.map((i) => T[i]!.name), rounds: sum(0), lost: sum(1), late40: sum(2), late80: sum(3),
      gaps: Object.fromEntries([...tr.gaps].sort((a, b) => a[0] - b[0]).map(([k, v]) => [String(k), v])),
    },
    argv: d.run.argv ?? [],
  };
  return { tracker: tr, stats, summary, events: tr.events.map(eventJson), timers, periodic };
}

export { DNS_PORT };
