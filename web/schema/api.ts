// What the server's API sends to the browser.

import type { EventJson, RunJson, StreamFields, SummaryJson } from "./files.ts";
import type { RunDetails } from "../analysis/details.ts";
import type { Series } from "../analysis/bins.ts";

export type { Series };

export type RunState = "running" | "finished" | "cut off";

export interface RunListEntry {
  id: string;
  start: number;
  /** seconds from the first to the last round */
  span: number;
  state: RunState;
  linkLabel: string;
  setup: string;
  interval: number;
  /** median loss of the ISP-side ICMP targets, % (from summary.json; null if none) */
  ispLossPct: number | null;
  slept: boolean;
  hasReport: boolean;
}

export interface TargetInfo {
  name: string;
  /** what to call it: label, known host name, or the name */
  title: string;
  addr: string;
  rank: number;
  protocol: "icmp" | "tcp" | "udp";
  extra: boolean;
  /** never answered this kind of probe: left out of the analysis */
  silent: boolean;
  /** over all rounds, as the report counts them: lost includes the resent ones */
  sent: number;
  lost: number;
  resent: number;
  lossPct: number;
}

export interface RunMeta {
  id: string;
  run: RunJson;
  state: RunState;
  rounds: number;
  /** wall time of the first and last round */
  start: number;
  end: number;
  targets: TargetInfo[];
  /** the analysis (analysis/summary.ts, as `report` does it); null until it's done.
   *  live: of a running run, the results so far (redone every 15 s), over `rounds` rounds */
  report: ({ live: boolean; rounds: number; at: number }
    & Pick<SummaryJson, "verdict" | "comparisons" | "realtime" | "timers" | "slept" | "misread" | "targets">) | null;
  /** loss events per segment */
  events: { loss: Record<string, number>; spike: number } | null;
  streams: StreamFields[];
  /** stream tests' load windows, including one running or cut off */
  loadWindows: [number, number, string][];
  sleep: { asleep: number; awake: number } | null;
  traceroute: string | null;
}

/** /api/runs/:id/details: what the tabs beyond the overview show (from the same analysis as
 *  the meta's report: `at` tells which) */
export type RunDetailsResponse = RunDetails & { at: number; live: boolean; rounds: number; events: EventJson[] };
