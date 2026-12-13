// The files of a run folder (format version 3), as netdiag.py writes them. See RUN_VERSION
// and RunLog in netdiag.py. Readers ignore record types and fields they don't know, and give
// missing fields a default: the format grows by new fields and types only.

export const RUN_VERSION = 3;

/** Target.rank in netdiag.py: the order along the path. A traced hop N gets RANK_HOP + N. */
export const RANK_ROUTER = 0;
export const RANK_ONT = 1;
export const RANK_HOP = 10;
export const RANK_DEST = 100;
export const DNS_PORT = 53;

export interface TargetJson {
  name: string;
  addr: string;
  rank: number;
  hop?: number | null;
  /** TCP connect to this port; null = ICMP (or UDP, see udp) */
  port?: number | null;
  /** ICMP packet size in bytes; null = small */
  size?: number | null;
  /** IP TOS byte of the probes */
  tos?: number;
  v6?: boolean;
  /** extra probes (size, marking, IPv6): compared, but out of the loss analysis */
  extra?: boolean;
  label?: string | null;
  /** UDP probe to this port: 53 = DNS query, else STUN */
  udp?: number | null;
}

export interface RunJson {
  version: number;
  start: number;
  argv?: string[];
  interval: number;
  link: string;
  link_label: string;
  iface: string;
  setup: "router" | "direct" | "router+ont" | string;
  targets: TargetJson[];
}

/** One line of probes.jsonl: rtt per target in run.json order. */
export interface ProbeLine {
  n: number;
  t: number;
  rtt: (number | null | { resent: number })[];
}

export interface LiveJson {
  pid: number | null;
  updated: number;
  rounds: number;
  state: "running" | "finished" | string;
}

export interface StreamFields {
  start: number;
  end: number;
  server: string;
  addr: string;
  rate_mbps: number;
  secs: number;
  packets: number | null;
  lost: number | null;
  loss_pct: number | null;
  jitter_ms: number | null;
  worst_100ms_pct: number | null;
  glitches: number | null;
  error: string;
  dir: "down" | "up" | "both" | string | null;
  got_mbps: number | null;
  up_packets: number | null;
  up_lost: number | null;
  up_loss_pct: number | null;
  up_jitter_ms: number | null;
  up_got_mbps: number | null;
}

/** log.jsonl records by type (only the fields the web UI uses are required). */
export type LogRecord =
  | { type: "traceroute"; t: number; dest: string; text: string }
  | { type: "traffic"; t: number; bytes_in: number; bytes_out: number; input_errors: number }
  | { type: "quality"; minute: number; send_ms: number; read_ms: number; misread: number }
  | { type: "clock"; t: number; offset_s: number; uncertainty_s: number }
  | { type: "misread"; t: number }
  | { type: "ttl"; target: string; t: number | null; ttl: number | null }
  | { type: "tos"; target: string; counts: Record<string, number> }
  | { type: "wifi"; t: number; rssi: number; noise: number; rate: number; channel: number }
  | { type: "wifi_scan"; scan: unknown }
  | { type: "stream_start"; t: number; until: number; load: string }
  | ({ type: "stream" } & StreamFields)
  | { type: "status"; t: number; text: string }
  | { type: "sleep"; asleep: number; awake: number; keep: number | null }
  | { type: "end"; t: number; reason: string };

/** summary.json, written by `report` (derived). Only what the web UI reads is typed. */
export interface SummaryTarget {
  name: string;
  addr: string;
  hop: number | null;
  probe: string;
  rank: number;
  sent: number;
  lost: number;
  loss_pct: number;
  resent: number;
  p50: number | null;
  silent: boolean;
  extra: boolean;
}

export interface SummaryJson {
  start: number;
  end: number;
  rounds: number;
  interval: number;
  /** where the loss starts: between `from` and `to`, loss share there before / after */
  verdict?: { from: string; to: string; loss_before: number; loss_after: number; segment: string } | null;
  shared?: unknown;
  periodic?: unknown;
  /** the Tests tab's comparisons: [title, plain-language text] */
  comparisons?: [string, string][] | null;
  slept?: [number, number] | null;
  misread?: number;
  timers?: { period: number; phase: number; hits: number; cycles: number }[] | null;
  stream?: StreamFields[];
  realtime?: {
    targets: string[];
    rounds: number;
    lost: number;
    late40: number;
    late80: number;
    gaps: Record<string, number>;
  };
  targets: SummaryTarget[];
}

/** One entry of events.json (derived). */
export interface EventJson {
  kind: "loss" | "spike" | string;
  /** segment the event is put in, see SEGMENT_SHORT */
  seg: string;
  /** first and last round */
  first: number;
  last: number;
  rounds: number;
  /** wall time of the first round */
  t: number;
  targets: string[];
  peak: number | null;
  desc: string;
}

/** SEGMENT_SHORT in netdiag.py, with its overrides for the setup (SEPARATE_ONT_SHORT,
 *  DIRECT_ONT_SHORT). */
export function segmentShort(seg: string, setup: string): string {
  return (setup === "direct" ? DIRECT_ONT_SHORT[seg] : setup === "router+ont" ? SEPARATE_ONT_SHORT[seg] : undefined)
    ?? SEGMENT_SHORT[seg] ?? seg;
}

const SEPARATE_ONT_SHORT: Record<string, string> = { local: "Wi-Fi / LAN", wan: "router ↔ ONT" };
const DIRECT_ONT_SHORT: Record<string, string> = { local: "cable Mac ↔ ONT", wan: "fiber line (ONT ↔ ISP)" };

/** SEGMENT_SHORT in netdiag.py (the texts for the default setup, router = modem). */
export const SEGMENT_SHORT: Record<string, string> = {
  local: "Wi-Fi / LAN",
  wan: "internet line (router ↔ ISP)",
  fiber: "fiber (ONT ↔ ISP)",
  isp: "ISP network",
  upstream: "beyond traced hops",
  onedest: "single destination",
  partial: "short loss, several targets",
  ratelimit: "hop rate-limit (harmless)",
  unclear: "before first answering hop",
};

export const isIcmp = (t: TargetJson): boolean => !t.port && !t.udp;
