// The Probes tab: one row per probe (ping, TCP and UDP to the same host are separate tests),
// and the loss and latency-spike events, newest first. The TUI's Live view, for a whole run.

import { useMemo, useRef, useState } from "react";
import {
  type SortingState, createColumnHelper, createSortedRowModel, rowSortingFeature, tableFeatures, useTable,
} from "@tanstack/react-table";
import { useVirtualizer } from "@tanstack/react-virtual";
import type { RunDetailsResponse, RunMeta, TargetInfo } from "../schema/api.ts";
import { type EventJson, RANK_DEST, segmentShort } from "../schema/files.ts";
import { clock, pct } from "./format.ts";

const features = tableFeatures({ rowSortingFeature, sortedRowModel: createSortedRowModel() });

type Row = TargetInfo & { order: number; p50: number | null; p95: number | null; where: string; resentPct: number | null };

const num = (v: number | null, d = 1) => (v === null ? "–" : v.toFixed(d));

const helper = createColumnHelper<typeof features, Row>();
/** right-aligned columns */
const NUM = new Set(["lossPct", "resentPct", "p50", "p95", "sent"]);
const columns = helper.columns([
  helper.accessor("title", {
    header: "probe",
    cell: (c) => <>{c.row.original.rank === RANK_DEST ? c.row.original.title : c.row.original.name}{c.row.original.extra ? <span className="faint"> (extra)</span> : null}</>,
  }),
  helper.accessor("where", { header: "address", cell: (c) => <span className="muted">{c.getValue()}</span> }),
  helper.accessor("protocol", { header: "", cell: (c) => <span className="muted">{({ icmp: "ping", tcp: "TCP", udp: "UDP" })[c.getValue()]}</span> }),
  helper.accessor("lossPct", { header: "loss", cell: (c) => <span className={c.getValue() >= 0.5 ? "loss" : ""}>{pct(c.getValue())}</span> }),
  helper.accessor("resentPct", { header: "resent", cell: (c) => (c.getValue() === null ? "" : pct(c.getValue())), sortUndefined: "last" }),
  helper.accessor("p50", { header: "p50 ms", cell: (c) => num(c.getValue()) }),
  helper.accessor("p95", { header: "p95 ms", cell: (c) => num(c.getValue()) }),
  helper.accessor("sent", { header: "probes" }),
]);

/** `children`: the charts of every probe, drawn in the table's order (as it is sorted) */
export function ProbesTab({ meta, details, children }: {
  meta: RunMeta; details: RunDetailsResponse; children?: (order: number[]) => React.ReactNode;
}) {
  const data = useMemo<Row[]>(() => meta.targets.map((t, i) => {
    const x = meta.run.targets[i]!;
    return {
      ...t, order: i, ...details.probes[i]!,
      where: x.port ? `${t.addr}:${x.port}` : x.udp ? `${t.addr} udp/${x.udp}` : t.addr,
      resentPct: t.protocol === "tcp" && t.sent ? (100 * t.resent) / t.sent : null,
    };
  }), [meta, details]);
  const [sorting, setSorting] = useState<SortingState>([]);
  const table = useTable({ features, columns, data, state: { sorting }, onSortingChange: setSorting });
  const rows = table.getRowModel().rows;

  return (
    <section>
      <p className="muted">
        One row per probe, over the whole run{details.live ? " so far" : ""}. Loss counts TCP probes that needed a resend; p50 / p95: the
        median and the slowest 5 % of the answers. Click a column to sort; grey rows never answered this kind of probe and are left out of the analysis.
      </p>
      <table className="grid">
        <thead>
          {table.getHeaderGroups().map((hg) => (
            <tr key={hg.id}>
              {hg.headers.map((h) => (
                <th key={h.id} className={`sortable ${NUM.has(h.column.id) ? "num" : ""}`} onClick={h.column.getToggleSortingHandler()}>
                  <table.FlexRender header={h} />
                  {({ asc: " ↑", desc: " ↓" } as Record<string, string>)[h.column.getIsSorted() as string] ?? ""}
                </th>
              ))}
            </tr>
          ))}
        </thead>
        <tbody>
          {rows.map((r, k) => {
            // without a sort: a gap between the ping, TCP and UDP probes, as in the TUI
            const gap = !sorting.length && k > 0 && rows[k - 1]!.original.protocol !== r.original.protocol;
            return [
              gap && <tr key={`${r.id}-gap`} className="gap"><td colSpan={8} /></tr>,
              <tr key={r.id} className={r.original.silent ? "dim" : ""}>
                {r.getAllCells().map((c) => (
                  <td key={c.id} className={NUM.has(c.column.id) ? "num" : ""}>
                    <table.FlexRender cell={c} />
                  </td>
                ))}
              </tr>,
            ];
          })}
        </tbody>
      </table>
      {children?.(rows.map((r) => r.original.order))}
      <h2>Events</h2>
      <Events meta={meta} events={details.events} timers={details.timers} />
    </section>
  );
}

/** fmt_dur() in netdiag.py */
const dur = (s: number) => (s < 1 ? `${(s * 1000).toFixed(0)} ms` : `${s.toFixed(1)} s`);

/** at_timer() in netdiag.py: a loss within the timer's window around its moment (following
 *  its drift, if it has one) */
function atTimer(c: RunDetailsResponse["timers"][number], t: number): boolean {
  const P = c.period;
  let d = ((((t - c.phase + P / 2) % P) + P) % P) - P / 2;
  if (c.drift && c.drift_fit) {
    const [mt, md, slope] = c.drift_fit;
    d -= md + slope * (t - mt);
  }
  return Math.abs(d) <= c.window;
}

function Events({ meta, events, timers }: { meta: RunMeta; events: EventJson[]; timers: RunDetailsResponse["timers"] }) {
  const [kind, setKind] = useState<"all" | "loss" | "spike">("all");
  const list = useMemo(() => events.filter((e) => kind === "all" || e.kind === kind).reverse(), [events, kind]);
  const box = useRef<HTMLDivElement>(null);
  const v = useVirtualizer({ count: list.length, getScrollElement: () => box.current, estimateSize: () => 22, overscan: 20 });
  const iv = meta.run.interval;
  const n = (k: string) => events.filter((e) => k === "all" || e.kind === k).length;
  return (
    <>
      <p className="muted">
        A loss event: probes lost in the same round (or rounds less than 250 ms apart), put where on the path they point; a latency spike: a ping
        answer {20} ms or more slower than its median. Rounds during a stream test are left out.{" "}
        {(["all", "loss", "spike"] as const).map((k) => (
          <button key={k} onClick={() => setKind(k)} style={{ fontWeight: kind === k ? 600 : 400, marginLeft: 4 }}>
            {k === "all" ? "all" : k === "loss" ? "loss" : "latency spikes"} ({n(k)})
          </button>
        ))}
      </p>
      <div className="events" ref={box}>
        <div className="row head"><span>time</span><span>type</span><span>lasted</span><span>where</span><span>what failed</span></div>
        <div style={{ height: v.getTotalSize(), position: "relative" }}>
          {v.getVirtualItems().map((it) => {
            const e = list[it.index]!;
            return (
              <div key={it.key} className="row" style={{ position: "absolute", top: it.start, left: 0, right: 0 }}>
                <span>{clock(e.t, true, iv < 1)}</span>
                <span className={e.kind === "loss" ? "loss" : "warn"}>{e.kind === "loss" ? "loss" : "spike"}</span>
                <span>{dur(e.rounds * iv)}</span>
                <span>{segmentShort(e.seg, meta.run.setup)}</span>
                <span className="muted" title={e.desc}>
                  {e.desc}{e.peak !== null ? ` (up to ${e.peak.toFixed(0)} ms)` : ""}
                  {e.kind === "loss" && (() => {
                    const c = timers.find((c) => atTimer(c, e.t));
                    return c ? <span className="warn"> ({c.period} s timer)</span> : null;
                  })()}
                </span>
              </div>
            );
          })}
        </div>
      </div>
    </>
  );
}
