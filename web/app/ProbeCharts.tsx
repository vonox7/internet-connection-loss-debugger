// Loss and latency over time for every probe, in the Probes table's order: the same bins,
// zoom and hover line as the overview's charts. Loss shares one scale, so the probes can be
// compared; latency has one per probe (the hosts are near and far). A chart is drawn only
// once it's scrolled near the screen.

import { useEffect, useMemo, useRef, useState } from "react";
import * as Plot from "@observablehq/plot";
import type { RunMeta, Series } from "../schema/api.ts";
import type { View } from "./live.ts";
import { MARGIN_LEFT, MARGIN_RIGHT, PlotChart } from "./PlotChart.tsx";
import { BLUE, LOAD, LOSS, RESENT, type Row, binAt, niceMax, rows, useDevicePixelRatio, useWidth } from "./Timeline.tsx";
import { clock, ms, pct } from "./format.ts";

const LOSS_H = 90;
const LAT_H = 100;

interface Props {
  meta: RunMeta;
  series: Series | null;
  /** target indices, in the table's order */
  order: number[];
  view: View;
  onZoom: (from: number, to: number) => void;
  onReset: () => void;
  onBins: (bins: number) => void;
}

/** renders its children only once it has come near the screen (and keeps them) */
function Near({ height, children }: { height: number; children: React.ReactNode }) {
  const box = useRef<HTMLDivElement>(null);
  const [near, setNear] = useState(false);
  useEffect(() => {
    const el = box.current;
    if (!el || near) return;
    const io = new IntersectionObserver(([e]) => e!.isIntersecting && setNear(true), { rootMargin: "600px 0px" });
    io.observe(el);
    return () => io.disconnect();
  }, [near]);
  return <div ref={box} style={{ minHeight: height }}>{near && children}</div>;
}

export function ProbeCharts({ meta, series, order, view, onZoom, onReset, onBins }: Props) {
  const box = useRef<HTMLDivElement>(null);
  const width = useWidth(box);
  const dpr = useDevicePixelRatio();
  const [hover, setHover] = useState<number | null>(null);

  const bins = width ? Math.max(10, Math.round((width - MARGIN_LEFT - MARGIN_RIGHT) * dpr)) : 0;
  useEffect(() => onBins(bins), [bins]);

  const s = series?.probes ? series : null;
  const domain: [number, number] | null = !s ? null
    : view.kind === "range" ? [view.from, view.to]
    : view.kind === "follow" ? [s.runEnd - view.seconds, s.runEnd + s.interval]
    : [s.runStart, s.runEnd + s.interval];

  const shown = order.filter((i) => !meta.targets[i]!.silent);
  const silent = order.filter((i) => meta.targets[i]!.silent);

  const loadMarks = useMemo(
    () => [Plot.rect(meta.loadWindows, { x1: (w: [number, number, string]) => new Date(w[0] * 1000), x2: (w: [number, number, string]) => new Date(w[1] * 1000), fill: LOAD, clip: true })],
    [meta.loadWindows],
  );

  // one loss scale for all probes
  const lossTop = useMemo(() => {
    if (!s) return 1;
    let m = 1;
    for (const i of shown) {
      const p = s.probes![i]!;
      for (let b = 0; b < p.lost.length; b++) m = Math.max(m, p.lost[b]! + p.resent[b]! + p.lostLoad[b]! + p.resentLoad[b]!);
    }
    return m;
  }, [s, shown.join()]);

  const charts = useMemo(() => {
    if (!s) return new Map<number, { loss: Plot.Markish[]; lossY: Plot.ScaleOptions; lat: Plot.Markish[]; latY: Plot.ScaleOptions }>();
    const out = new Map<number, { loss: Plot.Markish[]; lossY: Plot.ScaleOptions; lat: Plot.Markish[]; latY: Plot.ScaleOptions }>();
    for (const i of shown) {
      const p = s.probes![i]!;
      const tcp = meta.targets[i]!.protocol === "tcp";
      const data = tcp
        ? [...rows(s, (b) => ({ v: p.lost[b]! + p.lostLoad[b]!, kind: "lost" })), ...rows(s, (b) => ({ v: p.resent[b]! + p.resentLoad[b]!, kind: "resent" }))]
        : rows(s, (b) => ({ v: p.lost[b]! + p.lostLoad[b]!, kind: "lost" }));
      const loss = [
        ...loadMarks,
        Plot.areaY(data, { x: "t", y: "v", z: "kind", fill: (d: Row) => (d.kind === "lost" ? LOSS : RESENT), curve: "step-after", order: ["lost", "resent"], clip: true }),
        Plot.ruleY([0]),
      ];
      // spikes would flatten everything else: the axis ends a bit above most bins' maximum
      const maxes = p.max.filter((v): v is number => v !== null).sort((a, b) => a - b);
      const p50s = p.p50.filter((v): v is number => v !== null);
      const top = Math.max(niceMax(p50s, 1) * 1.3, (maxes[Math.floor(maxes.length * 0.95)] ?? 1) * 1.1);
      const lat = rows(s, (b) => ({ min: p.min[b]!, p50: p.p50[b]!, max: p.max[b]! }));
      out.set(i, {
        loss,
        lossY: { domain: [0, lossTop], nice: true, tickFormat: (v: number) => `${v}%`, ticks: 3 },
        lat: [
          ...loadMarks,
          Plot.areaY(lat, { x: "t", y1: "min", y2: "max", curve: "step-after", fill: BLUE, fillOpacity: 0.18, clip: true }),
          Plot.lineY(lat, { x: "t", y: "p50", curve: "step-after", stroke: BLUE, strokeWidth: 0.35, clip: true }),
        ],
        latY: { domain: [0, top], nice: true, tickFormat: (v: number) => `${v} ms`, ticks: 3, clamp: true },
      });
    }
    return out;
  }, [s, loadMarks, lossTop, shown.join()]);

  const b = s && hover !== null ? binAt(s, hover) : null;
  const k = s?.roundsPerBin ?? 1;
  const binS = k * (s?.interval ?? 0);
  const binText = binS >= 1 ? `${binS.toFixed(binS >= 10 ? 0 : 1)} s` : `${(binS * 1000).toFixed(0)} ms`;

  return (
    <section ref={box}>
      <div className="timeline-head">
        <h2>Each probe over time</h2>
        <span className="muted">
          loss{meta.loadWindows.length ? " (grey: during a stream test)" : ""}, one scale for all · latency: line = median,
          band = fastest to slowest · {s ? `${binText} per bin · ` : ""}drag to zoom
        </span>
        {view.kind === "follow" && <span className="badge running">following the end</span>}
        {view.kind !== "all" && <button onClick={onReset}>zoom out</button>}
      </div>
      <div className="readout">
        {s && b !== null
          ? <>{clock(s.t0[b]!, true, binS < 1)}–{clock(s.t1[b]!, true, binS < 1)}{s.quiet[b]! < s.rounds[b]! && <> · {s.quiet[b]! ? `${s.rounds[b]! - s.quiet[b]!} of ${s.rounds[b]} rounds` : "all"} during a stream test</>}</>
          : <span className="faint">move the mouse over a chart for its values</span>}
      </div>
      {!s && <p className="muted">Loading the charts…</p>}
      {s && domain && width > 0 && shown.map((i) => {
        const t = meta.targets[i]!;
        const p = s.probes![i]!;
        const c = charts.get(i)!;
        const proto = ({ icmp: "ping", tcp: "TCP", udp: "UDP" })[t.protocol];
        return (
          <div key={t.name} className="probe-chart">
            <div className="chart-title">
              {t.title}{t.title !== t.name ? <span className="muted"> · {t.name}</span> : null} <span className="muted">· {t.addr} · {proto}</span>
              <span className="probe-values">
                {b !== null ? (
                  <>
                    lost <b className={p.lost[b]! + p.lostLoad[b]! > 0 ? "loss" : ""}>{pct(p.lost[b]! + p.lostLoad[b]!)}</b>
                    {t.protocol === "tcp" && <> · resent {pct(p.resent[b]! + p.resentLoad[b]!)}</>}
                    {" · "}{ms(p.min[b])} / <b>{ms(p.p50[b])}</b> / {ms(p.max[b])}
                  </>
                ) : (
                  <>lost <b className={t.lossPct >= 0.5 ? "loss" : ""}>{pct(t.lossPct)}</b> over the whole run</>
                )}
              </span>
            </div>
            <Near height={LOSS_H + LAT_H}>
              <PlotChart width={width} height={LOSS_H} domain={domain} marks={c.loss} y={c.lossY} hover={hover} onHover={setHover} onZoom={onZoom} onReset={onReset} />
              <PlotChart width={width} height={LAT_H} domain={domain} marks={c.lat} y={c.latY} hover={hover} onHover={setHover} onZoom={onZoom} onReset={onReset} />
            </Near>
          </div>
        );
      })}
      {silent.length > 0 && (
        <p className="faint">No charts for {silent.map((i) => meta.targets[i]!.name).join(", ")}: never answered this kind of probe.</p>
      )}
    </section>
  );
}
