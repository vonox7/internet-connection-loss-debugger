// A run in memory: what the store reads from a run folder, in a form the analysis can work on
// quickly (typed arrays, one per target). Pure data, no I/O.

import {
  type LogRecord, type RunJson, type StreamFields, type TargetJson,
  RANK_DEST, RANK_HOP, RANK_ONT, DNS_PORT, isIcmp,
} from "../schema/files.ts";

/** rtt value of a TCP probe answered only after a resend (an RTT is never negative) */
export const RESENT = -1;

/** A growable Float64Array / Float32Array: appended to as probes.jsonl grows. */
export class Column<A extends Float64Array | Float32Array> {
  data: A;
  length = 0;
  constructor(private make: (n: number) => A, capacity = 1024) {
    this.data = make(capacity);
  }
  push(v: number): void {
    if (this.length === this.data.length) {
      const bigger = this.make(this.data.length * 2);
      bigger.set(this.data);
      this.data = bigger;
    }
    this.data[this.length++] = v;
  }
  truncate(n: number): void {
    this.length = Math.min(this.length, n);
  }
  /** the filled part (a view, no copy) */
  view(): A {
    return this.data.subarray(0, this.length) as A;
  }
}

/** (start, end, load) wall times of a stream test: the rounds in between felt its load */
export type LoadWindow = [start: number, end: number, load: string];

export interface RunData {
  run: RunJson;
  targets: TargetJson[];
  /** send time per round (wall clock, s) */
  t: Column<Float64Array>;
  /** per target, index = round: ms, NaN = lost, RESENT = answered after a resend */
  rtt: Column<Float64Array>[];
  /** per target: round -> handshake ms of a resent TCP probe */
  resendMs: Map<number, number>[];
  /** per target, kept up to date as rounds are added: no answer, answered after a resend */
  nanCount: number[];
  resentCount: number[];
  traffic: { t: number; bytesIn: number; bytesOut: number; inputErrors: number }[];
  streams: StreamFields[];
  /** stream tests, plus one still running (or cut off) at the end */
  windows: LoadWindow[];
  /** a stream_start without its result yet */
  pendingStream: LoadWindow | null;
  /** clock checks against time.apple.com: [t, offset s, uncertainty s] */
  clockChecks: [number, number, number][];
  /** per minute (the last record of a minute wins): [minute, send ms, read ms, misread] */
  quality: Map<number, [number, number, number, number]>;
  /** wall times of replies this Mac read too late */
  misread: number[];
  /** per target: (wall time, new TTL) */
  ttlChanges: [number, number | null][][];
  /** per target: TTL of the last reply (null: none yet) */
  ttl: (number | null)[];
  /** per target: TOS byte of the replies -> count */
  replyTos: Map<number, number>[];
  /** times --status-cmd ran */
  statusRuns: number;
  sleep: { asleep: number; awake: number; keep: number | null } | null;
  end: { t: number; reason: string } | null;
  traceroute: string | null;
}

export function emptyRun(run: RunJson): RunData {
  return {
    run,
    targets: run.targets,
    t: new Column((n) => new Float64Array(n)),
    // Float64, as in Python: the analysis compares RTTs against thresholds
    rtt: run.targets.map(() => new Column((n) => new Float64Array(n))),
    resendMs: run.targets.map(() => new Map()),
    nanCount: run.targets.map(() => 0),
    resentCount: run.targets.map(() => 0),
    traffic: [],
    streams: [],
    windows: [],
    pendingStream: null,
    clockChecks: [],
    quality: new Map(),
    misread: [],
    ttlChanges: run.targets.map(() => []),
    ttl: run.targets.map(() => null),
    replyTos: run.targets.map(() => new Map()),
    statusRuns: 0,
    sleep: null,
    end: null,
    traceroute: null,
  };
}

/** Add one line of probes.jsonl. */
export function addProbe(d: RunData, line: { t: number; rtt: unknown[] }): void {
  if (line.rtt.length !== d.targets.length) {
    throw new Error(`probes.jsonl: ${line.rtt.length} values, run.json has ${d.targets.length} targets`);
  }
  const n = d.t.length;
  d.t.push(line.t);
  for (let i = 0; i < line.rtt.length; i++) {
    const v = line.rtt[i];
    const col = d.rtt[i]!;
    if (typeof v === "number") col.push(v);
    else if (v && typeof v === "object" && "resent" in v) {
      col.push(RESENT);
      d.resentCount[i]!++;
      d.resendMs[i]!.set(n, Number((v as { resent: unknown }).resent) || 0);
    } else {
      col.push(NaN);
      d.nanCount[i]!++;
    }
  }
}

/** Add one record of log.jsonl (unknown types are skipped). */
export function addLog(d: RunData, r: LogRecord | { type: string }): void {
  const rec = r as LogRecord;
  switch (rec.type) {
    case "traffic":
      d.traffic.push({ t: rec.t, bytesIn: rec.bytes_in, bytesOut: rec.bytes_out, inputErrors: rec.input_errors ?? 0 });
      break;
    case "clock":
      d.clockChecks.push([rec.t, rec.offset_s, rec.uncertainty_s]);
      break;
    case "quality":
      d.quality.set(rec.minute, [rec.minute, rec.send_ms, rec.read_ms, rec.misread]);
      break;
    case "misread":
      d.misread.push(rec.t);
      break;
    case "ttl": {
      const i = d.targets.findIndex((t) => t.name === rec.target);
      if (i < 0) break;
      if (rec.t != null) d.ttlChanges[i]!.push([rec.t, rec.ttl]);
      if (rec.ttl != null) d.ttl[i] = rec.ttl;
      break;
    }
    case "tos": {
      const i = d.targets.findIndex((t) => t.name === rec.target);
      if (i >= 0) d.replyTos[i] = new Map(Object.entries(rec.counts).map(([k, v]) => [Number(k), v]));
      break;
    }
    case "status":
      d.statusRuns++;
      break;
    case "stream_start":
      d.pendingStream = [rec.t, rec.until, rec.load];
      break;
    case "stream": {
      const { type: _, ...s } = rec;
      const st = { ...s, dir: s.dir || "down" };
      d.streams.push(st);
      d.windows.push(streamWindow(st));
      d.pendingStream = null;
      break;
    }
    case "sleep":
      d.sleep = { asleep: rec.asleep, awake: rec.awake, keep: rec.keep };
      break;
    case "end":
      d.end = { t: rec.t, reason: rec.reason };
      break;
    case "traceroute":
      d.traceroute = `${rec.dest}\n${rec.text}`;
      break;
  }
}

/** stream_window() in netdiag.py: a test that found no server put no load on the line. */
export function streamWindow(s: StreamFields): LoadWindow {
  const load = `${s.dir || "down"} ${s.rate_mbps} Mbit/s`;
  return s.error ? [s.start, s.start, load] : [s.start, s.end + 0.3, load];
}

/** The rounds after a sleep's `keep` are void (sent around the sleep). */
export function rounds(d: RunData): number {
  const keep = d.sleep?.keep;
  return keep == null ? d.t.length : Math.min(d.t.length, keep);
}

/** All load windows, including a test still running or cut off at the end. */
export function loadWindows(d: RunData): LoadWindow[] {
  return d.pendingStream ? [...d.windows, d.pendingStream] : d.windows;
}

export type Protocol = "icmp" | "tcp" | "udp";
export const protocolOf = (t: TargetJson): Protocol => (t.port ? "tcp" : t.udp ? "udp" : "icmp");

/** Target groups as the Python analysis uses them (EventTracker). Indexes into targets. */
export interface Groups {
  /** not extra: in the loss analysis */
  main: number[];
  /** ISP side: after the home router / ONT, per protocol */
  isp: Record<Protocol, number[]>;
  /** the ISP's first router (lowest traced ICMP hop), for latency */
  firstHop: number | null;
  home: number[];
  internet: number[];
  stun: number[];
}

export function groups(targets: TargetJson[], silent: Set<string>): Groups {
  const idx = targets.map((_, i) => i);
  const alive = idx.filter((i) => !targets[i]!.extra && !silent.has(targets[i]!.name));
  const isp = (p: Protocol) => alive.filter((i) => targets[i]!.rank > RANK_ONT && protocolOf(targets[i]!) === p);
  const hops = alive.filter((i) => {
    const t = targets[i]!;
    return t.rank >= RANK_HOP && t.rank < RANK_DEST && isIcmp(t);
  });
  hops.sort((a, b) => targets[a]!.rank - targets[b]!.rank);
  const dest = alive.filter((i) => targets[i]!.rank === RANK_DEST);
  return {
    main: alive,
    isp: { icmp: isp("icmp"), tcp: isp("tcp"), udp: isp("udp") },
    firstHop: hops[0] ?? null,
    home: alive.filter((i) => targets[i]!.rank <= RANK_ONT && isIcmp(targets[i]!)),
    internet: dest.filter((i) => !targets[i]!.udp || targets[i]!.udp === DNS_PORT),
    stun: dest.filter((i) => !!targets[i]!.udp && targets[i]!.udp !== DNS_PORT),
  };
}

/** Targets that don't answer this kind of probe at all (≥ 90% without an answer while others
 *  answer). A simpler stand-in for the Python's running check, used when there is no
 *  summary.json. */
export function silentTargets(d: RunData): Set<string> {
  const n = rounds(d);
  const out = new Set<string>();
  if (n < 40) return out;
  const counts = targetCounts(d);
  const share = counts.map((c) => (c.lost - c.resent) / n);
  if (share.every((x) => x >= 0.9)) return out; // nothing answered: an outage
  d.targets.forEach((t, i) => {
    if (!t.extra && share[i]! >= 0.9) out.add(t.name);
  });
  return out;
}

/** Probes sent, lost (no answer, or answered only after a resend) and resent per target,
 *  over all rounds: analyze_series() in netdiag.py. */
export function targetCounts(d: RunData): { sent: number; lost: number; resent: number }[] {
  const n = rounds(d);
  if (n === d.t.length) {
    return d.targets.map((_, i) => ({ sent: n, lost: d.nanCount[i]! + d.resentCount[i]!, resent: d.resentCount[i]! }));
  }
  // a sleep made the last rounds void: count the rest
  return d.rtt.map((col) => {
    const v = col.view();
    let lost = 0, resent = 0;
    for (let i = 0; i < n; i++) {
      const x = v[i]!;
      if (Number.isNaN(x)) lost++;
      else if (x === RESENT) resent++;
    }
    return { sent: n, lost: lost + resent, resent };
  });
}
