// The Trends: per topic one chart over the run and a table per series (mean, the middle 80 %
// of its time slots, the first and the last hour), as the TUI's Trends views and the report.

import { useEffect, useRef, useState } from "react";
import * as Plot from "@observablehq/plot";
import type { TrendChart, TrendPart } from "../analysis/trends.ts";
import { useWidth } from "./Timeline.tsx";

/** Okabe–Ito: tellable apart with color blindness too */
export const SERIES = ["#0072b2", "#d55e00", "#009e73", "#cc79a7", "#e69f00", "#56b4e9"];
const GREY = "#c7c7cc";

const pad = (n: number) => String(n).padStart(2, "0");
const hhmm = (d: Date) => `${pad(d.getHours())}:${pad(d.getMinutes())}`;

function fmt(unit: string, v: number | null): string {
  if (v === null) return "–";
  return unit === "%" ? `${v.toFixed(2)}%` : unit === "ms" ? v.toFixed(1) : v.toFixed(0);
}

/** a count has whole-number ticks: up to 4, all of them */
function countTicks(unit: string, domain: [number, number]): number | number[] {
  if (unit === "%" || unit === "ms" || unit === "dBm" || domain[1] > 4) return 4;
  return Array.from({ length: Math.ceil(domain[1]) + 1 }, (_, i) => i);
}

function Chart({ c }: { c: TrendChart }) {
  const box = useRef<HTMLDivElement>(null);
  const width = useWidth(box);
  const [sel, setSel] = useState<number | null>(null);
  useEffect(() => {
    const el = box.current;
    if (!el || width <= 0) return;
    const flat = c.series.flatMap((s) => s.values.filter((v): v is number => v !== null));
    // from 0; a series that stays at 0 still gets a scale (to 1, or 1 % for a share)
    let domain: [number, number] = [0, Math.max(...flat) || 1];
    if (c.unit === "ms" || c.unit === "dBm") {
      // around the values, not from 0, but at least ±5 % so a little noise doesn't look dramatic
      const lo = Math.min(...flat), hi = Math.max(...flat);
      const p = Math.max(0, (0.1 * Math.abs(hi) - (hi - lo)) / 2);
      domain = [lo - p, hi + p];
    }
    // the most important line (first) on top, or the one picked in the table
    const order = c.series.map((_, i) => i).reverse();
    const drawn = sel === null ? order : [...order.filter((i) => i !== sel), sel];
    const few = c.slots.length < 40;
    const marks = drawn.flatMap((i) => {
      let data = c.slots.map((t, k) => ({ t: new Date(t * 1000), v: c.series[i]!.values[k] }));
      // a series measured now and then (the clock checks) is joined through its points; a
      // regular one keeps its gaps (minutes without data)
      const sparse = data.filter((d) => d.v !== null).length < data.length / 2;
      if (sparse) data = data.filter((d) => d.v !== null);
      const stroke = sel === null || sel === i ? SERIES[i % SERIES.length]! : GREY;
      return [
        Plot.line(data, { x: "t", y: "v", stroke, strokeWidth: sel === i ? 1.5 : 0.75  }), // a null value leaves a gap
        ...(few || sparse ? [Plot.dot(data.filter((d) => d.v !== null), { x: "t", y: "v", fill: stroke, r: 1.5 })] : []),
      ];
    });
    const chart = Plot.plot({
      width, height: 150, marginLeft: 48, marginRight: 22, marginTop: 6, marginBottom: 20,
      style: { fontSize: "11px" },
      x: { type: "time", label: null, tickFormat: hhmm, ticks: Math.max(2, Math.floor(width / 90)) },
      y: { grid: true, label: null, domain, nice: true, tickFormat: (v: number) => fmt(c.unit, v), ticks: countTicks(c.unit, domain) },
      marks,
    });
    el.querySelector("svg, figure")?.remove();
    el.prepend(chart);
    return () => chart.remove();
  }, [c, width, sel]);

  return (
    <div className="trend">
      <h3>{c.title} <span className="muted">· {c.unit ? `${c.unit} · ` : ""}{c.k}-min slots</span></h3>
      <div ref={box} />
      <table className="grid">
        <thead>
          <tr><th /><th className="num">mean</th><th className="num" title="the middle 80 % of the slots' values">range (10–90 %)</th><th className="num">start</th><th className="num">end</th></tr>
        </thead>
        <tbody>
          {c.series.map((s, i) => (
            <tr key={s.label} className={sel === i ? "sel" : ""} onClick={() => setSel(sel === i ? null : i)}>
              <td><span className="key" style={{ background: SERIES[i % SERIES.length] }} />{s.label}</td>
              <td className="num">{fmt(c.unit, s.mean)}</td>
              <td className="num">{s.lo === null ? "–" : `${fmt(c.unit, s.lo)} – ${fmt(c.unit, s.hi)}`}</td>
              <td className="num">{fmt(c.unit, s.start)}</td>
              <td className="num">{fmt(c.unit, s.end)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function TrendCharts({ charts, parts }: { charts: TrendChart[]; parts: TrendPart[] }) {
  const shown = charts.filter((c) => parts.includes(c.part));
  if (!shown.length) return <p className="muted">No trends yet: they need the first minutes of the run.</p>;
  return <div className="trends">{shown.map((c) => <Chart key={c.title} c={c} />)}</div>;
}

export function TrendsTab({ charts }: { charts: TrendChart[] }) {
  return (
    <section>
      <p className="muted">
        What changed over the run, and what didn't. Start and end: the first and the last hour (a quarter of a shorter run). Rounds during a stream
        test are left out. Click a row to pick out its line.
      </p>
      <h2>Loss and latency</h2>
      <TrendCharts charts={charts} parts={["loss"]} />
      {charts.some((c) => c.part === "tests") && (
        <>
          <h2>Tests</h2>
          <TrendCharts charts={charts} parts={["tests"]} />
        </>
      )}
    </section>
  );
}
