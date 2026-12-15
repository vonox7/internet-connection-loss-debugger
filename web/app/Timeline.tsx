// Loss over time on the ISP side (per protocol) and the latency to the ISP's first router,
// on one shared time axis: drag in any chart to zoom all of them, double-click to zoom out.

import { useEffect, useMemo, useRef, useState } from "react";
import * as Plot from "@observablehq/plot";
import type { RunMeta, Series } from "../schema/api.ts";
import type { View } from "./live.ts";
import { MARGIN_LEFT, MARGIN_RIGHT, PlotChart } from "./PlotChart.tsx";
import { clock, ms, pct } from "./format.ts";

export const LOSS = "#c4161c";
export const RESENT = "#c99700";
export const BLUE = "#0072b2";
export const LOAD = "#e8e8ec";
/** loss at the first regular timer, and at any further one (the TUI's blue and green) */
export const TIMER = "#0072b2";
export const OTHER_TIMER = "#009e73";

/** Device pixels per CSS pixel, kept up to date when the window moves to another screen. */
export function useDevicePixelRatio(): number {
  const [dpr, setDpr] = useState(() => devicePixelRatio || 1);
  useEffect(() => {
    const mq = matchMedia(`(resolution: ${dpr}dppx)`);
    const on = () => setDpr(devicePixelRatio || 1);
    mq.addEventListener("change", on);
    return () => mq.removeEventListener("change", on);
  }, [dpr]);
  return dpr;
}

export function useWidth(ref: React.RefObject<HTMLElement | null>): number {
  const [w, setW] = useState(0);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const ro = new ResizeObserver(([e]) => setW(Math.floor(e!.contentRect.width)));
    ro.observe(el);
    return () => ro.disconnect();
  }, [ref]);
  return w;
}

/** index of the bin under wall time t */
export function binAt(s: Series, t: number): number | null {
  let lo = 0, hi = s.t0.length - 1;
  if (hi < 0 || t < s.t0[0]! || t > s.t1[hi]!) return null;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (s.t0[mid]! <= t) lo = mid;
    else hi = mid - 1;
  }
  return lo;
}

export type Row = { t: Date; [k: string]: number | Date | null | string };

/** step-after needs one more point at the end of the last bin */
export function rows(s: Series, pick: (i: number) => Record<string, number | null | string>): Row[] {
  const out: Row[] = s.t0.map((t, i) => ({ t: new Date(t * 1000), ...pick(i) }));
  const last = s.t0.length - 1;
  if (last >= 0) out.push({ t: new Date(s.t1[last]! * 1000), ...pick(last) });
  return out;
}

export function niceMax(values: number[], floor: number): number {
  let m = floor;
  for (const v of values) if (v > m) m = v;
  return m;
}

interface Props {
  meta: RunMeta;
  series: Series | null;
  error: string | null;
  view: View;
  /** a range dragged out in a chart (s) */
  onZoom: (from: number, to: number) => void;
  onReset: () => void;
  /** how many bins the charts can show: one per physical pixel of the plot area */
  onBins: (bins: number) => void;
  /** ping losses at a statistically significant timer: [send time, share lost, timer] */
  timerLoss?: [number, number, number][];
  /** the statistically significant timers' periods (s), first one first */
  timers?: number[];
}

/** Per bin, % of its probes lost at the first timer and at the others. */
function timerShares(s: Series, loss: [number, number, number][]): [number[], number[]] {
  const first = s.t0.map(() => 0), other = s.t0.map(() => 0);
  for (const [t, share, k] of loss) {
    // the last bin starting at or before t
    let lo = 0, hi = s.t0.length - 1;
    if (hi < 0 || t < s.t0[0]!) continue;
    while (lo < hi) {
      const m = (lo + hi + 1) >> 1;
      if (s.t0[m]! <= t) lo = m;
      else hi = m - 1;
    }
    if (t > s.t1[lo]!) continue;
    (k ? other : first)[lo]! += share;
  }
  for (let b = 0; b < first.length; b++) {
    const n = s.rounds[b]! || 1;
    first[b] = (100 * first[b]!) / n;
    other[b] = (100 * other[b]!) / n;
  }
  return [first, other];
}

export function Timeline({ meta, series, error, view, onZoom, onReset, onBins, timerLoss, timers = [] }: Props) {
  const box = useRef<HTMLDivElement>(null);
  const width = useWidth(box);
  const dpr = useDevicePixelRatio();
  const [hover, setHover] = useState<number | null>(null);

  const bins = width ? Math.max(10, Math.round((width - MARGIN_LEFT - MARGIN_RIGHT) * dpr)) : 0;
  useEffect(() => onBins(bins), [bins]);

  const domain: [number, number] | null = !series ? null
    : view.kind === "range" ? [view.from, view.to]
    : view.kind === "follow" ? [series.runEnd - view.seconds, series.runEnd + series.interval]
    : [series.runStart, series.runEnd + series.interval];

  const loadMarks = useMemo(
    () => [Plot.rect(meta.loadWindows, { x1: (w: [number, number, string]) => new Date(w[0] * 1000), x2: (w: [number, number, string]) => new Date(w[1] * 1000), fill: LOAD, clip: true })],
    [meta.loadWindows],
  );

  const shares = useMemo(() => (series && timerLoss?.length ? timerShares(series, timerLoss) : null), [series, timerLoss]);

  const charts = useMemo(() => {
    if (!series) return [];
    const s = series;
    const out: { key: string; title: string; note: string; height: number; marks: Plot.Markish[]; y: Plot.ScaleOptions }[] = [];
    const lossY = (vals: number[]): Plot.ScaleOptions => ({ domain: [0, niceMax(vals, 1)], nice: true, tickFormat: (v: number) => `${v}%`, ticks: 4 });
    if (s.groups.icmp.length) {
      const outages = s.t0.flatMap((t, i) => (s.outages[i]! > 0 ? [{ t: new Date(((t + s.t1[i]!) / 2) * 1000) }] : []));
      out.push({
        key: "icmp", title: "Ping (ICMP)", note: `${s.groups.icmp.length} targets after your router; ▼ = all of them lost at once`, height: 120,
        y: lossY(s.icmp.map((v, i) => v + s.icmpLoad[i]!)),
        marks: [
          ...loadMarks,
          // bottom up: the first timer, the other timers, the random rest
          Plot.areaY([
            ...(shares ? rows(s, (i) => ({ v: shares[0][i]!, kind: "timer" })) : []),
            ...(shares ? rows(s, (i) => ({ v: shares[1][i]!, kind: "other" })) : []),
            ...rows(s, (i) => ({ v: Math.max(0, s.icmp[i]! + s.icmpLoad[i]! - (shares ? shares[0][i]! + shares[1][i]! : 0)), kind: "random" })),
          ], {
            x: "t", y: "v", z: "kind", fill: (d: Row) => (d.kind === "timer" ? TIMER : d.kind === "other" ? OTHER_TIMER : LOSS),
            curve: "step-after", order: ["timer", "other", "random"], clip: true,
          }),
          Plot.dot(outages, { x: "t", frameAnchor: "top", symbol: "triangle2", r: 3, fill: "#1d1d1f", rotate: 180, clip: true }),
          Plot.ruleY([0]),
        ],
      });
    }
    if (s.groups.tcp.length) {
      const data = [
        ...rows(s, (i) => ({ v: s.tcpLost[i]! + s.tcpLostLoad[i]!, kind: "lost" })),
        ...rows(s, (i) => ({ v: s.tcpResent[i]! + s.tcpResentLoad[i]!, kind: "resent" })),
      ];
      out.push({
        key: "tcp", title: "TCP handshakes", note: `${s.groups.tcp.length} targets; resent = lost, but TCP's resend got through`, height: 120,
        y: lossY(s.tcpLost.map((v, i) => v + s.tcpResent[i]! + s.tcpLostLoad[i]! + s.tcpResentLoad[i]!)),
        marks: [
          ...loadMarks,
          Plot.areaY(data, { x: "t", y: "v", z: "kind", fill: (d: Row) => (d.kind === "lost" ? LOSS : RESENT), curve: "step-after", order: ["lost", "resent"], clip: true }),
          Plot.ruleY([0]),
        ],
      });
    }
    if (s.groups.udp.length) {
      out.push({
        key: "udp", title: "UDP (DNS queries, STUN)", note: `${s.groups.udp.length} targets`, height: 120,
        y: lossY(s.udp.map((v, i) => v + s.udpLoad[i]!)),
        marks: [
          ...loadMarks,
          Plot.areaY(rows(s, (i) => ({ v: s.udp[i]! + s.udpLoad[i]! })), { x: "t", y: "v", curve: "step-after", fill: LOSS, clip: true }),
          Plot.ruleY([0]),
        ],
      });
    }
    if (s.groups.firstHop) {
      // spikes would flatten everything else: the axis ends a bit above most bins' maximum
      const maxes = s.latMax.filter((v): v is number => v !== null).sort((a, b) => a - b);
      const p50s = s.latP50.filter((v): v is number => v !== null);
      const top = Math.max(niceMax(p50s, 1) * 1.3, (maxes[Math.floor(maxes.length * 0.95)] ?? 1) * 1.1);
      const data = rows(s, (i) => ({ min: s.latMin[i]!, p50: s.latP50[i]!, max: s.latMax[i]! }));
      out.push({
        key: "lat", title: "Latency to the ISP's first router", note: `${s.groups.firstHop}; line = median, band = fastest to slowest`, height: 130,
        y: { domain: [0, top], nice: true, tickFormat: (v: number) => `${v} ms`, ticks: 4, clamp: true },
        marks: [
          ...loadMarks,
          Plot.areaY(data, { x: "t", y1: "min", y2: "max", curve: "step-after", fill: BLUE, fillOpacity: 0.18, clip: true }),
          Plot.lineY(data, { x: "t", y: "p50", curve: "step-after", stroke: BLUE, strokeWidth: 0.35, clip: true }),
        ],
      });
    }
    return out;
  }, [series, loadMarks, shares]);

  const i = series && hover !== null ? binAt(series, hover) : null;
  const k = series?.roundsPerBin ?? 1;
  const binText = series ? (k * series.interval >= 1 ? `${(k * series.interval).toFixed(k * series.interval >= 10 ? 0 : 1)} s` : `${(k * series.interval * 1000).toFixed(0)} ms`) : "";

  return (
    <section ref={box}>
      <div className="timeline-head">
        <h2>Loss over time</h2>
        <span className="muted">
          ISP side{meta.loadWindows.length ? " (grey: during a stream test)" : ""} · {binText} per bin · drag to zoom
        </span>
        {view.kind === "follow" && <span className="badge running">following the end</span>}
        {view.kind !== "all" && <button onClick={onReset}>zoom out</button>}
      </div>
      <div className="readout">
        {series && i !== null ? (
          <>
            {clock(series.t0[i]!, true, k * series.interval < 1)}–{clock(series.t1[i]!, true, k * series.interval < 1)}
            {series.groups.icmp.length > 0 && <> · ping <b className={series.icmp[i]! + series.icmpLoad[i]! > 0 ? "loss" : ""}>{pct(series.icmp[i]! + series.icmpLoad[i]!)}</b></>}
            {shares && shares[0][i]! + shares[1][i]! > 0 && <> (at a timer {pct(shares[0][i]! + shares[1][i]!)})</>}
            {series.groups.tcp.length > 0 && <> · TCP lost {pct(series.tcpLost[i]! + series.tcpLostLoad[i]!)}, resent {pct(series.tcpResent[i]! + series.tcpResentLoad[i]!)}</>}
            {series.groups.udp.length > 0 && <> · UDP {pct(series.udp[i]! + series.udpLoad[i]!)}</>}
            {series.outages[i]! > 0 && <> · <b>{series.outages[i]} full outages</b></>}
            {series.groups.firstHop && <> · latency {ms(series.latMin[i])} / <b>{ms(series.latP50[i])}</b> / {ms(series.latMax[i])}</>}
            {series.quiet[i]! < series.rounds[i]! && <> · {series.quiet[i]! ? `${series.rounds[i]! - series.quiet[i]!} of ${series.rounds[i]} rounds` : "all"} during a stream test</>}
          </>
        ) : (
          <span className="faint">move the mouse over a chart for its values</span>
        )}
      </div>
      {error && <div className="note">{error}</div>}
      {domain && width > 0 && charts.map((c) => (
        <div key={c.key}>
          <div className="chart-title">{c.title} <span className="muted">· {c.note}</span></div>
          <PlotChart
            width={width}
            height={c.height}
            domain={domain}
            marks={c.marks}
            y={c.y}
            hover={hover}
            onHover={setHover}
            onZoom={onZoom}
            onReset={onReset}
          />
        </div>
      ))}
      {series && (
        <div className="legend" style={{ marginTop: 6 }}>
          <span><i style={{ background: LOSS }} />lost{timers.length > 0 && series.groups.icmp.length > 0 && " (ping: random loss)"}</span>
          {timers.length > 0 && series.groups.icmp.length > 0 && <span><i style={{ background: TIMER }} />at the timer every {timers[0]} s</span>}
          {timers.length > 1 && series.groups.icmp.length > 0 && <span><i style={{ background: OTHER_TIMER }} />at the other timers (every {timers.slice(1).join(", ")} s)</span>}
          {series.groups.tcp.length > 0 && <span><i style={{ background: RESENT }} />TCP resent</span>}
          {meta.loadWindows.length > 0 && <span><i style={{ background: LOAD }} />during a stream test</span>}
        </div>
      )}
    </section>
  );
}
