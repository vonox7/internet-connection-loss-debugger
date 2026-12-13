// One Observable Plot chart. Plot draws outside React: the chart is drawn again only when its
// marks or size change; the hover line and the zoom selection are plain elements on top, so
// moving the mouse never redraws a chart.

import { useEffect, useRef, useState } from "react";
import * as Plot from "@observablehq/plot";

export const MARGIN_LEFT = 48;
export const MARGIN_RIGHT = 14;

interface Props {
  width: number;
  height: number;
  /** x domain, wall time (s) */
  domain: [number, number];
  marks: Plot.Markish[];
  y?: Plot.ScaleOptions;
  /** wall time (s) under the mouse in any chart, or null */
  hover: number | null;
  onHover: (t: number | null) => void;
  /** a range dragged out with the mouse (s) */
  onZoom: (from: number, to: number) => void;
  onReset: () => void;
}

const pad = (n: number) => String(n).padStart(2, "0");

/** 24-hour ticks; with seconds when zoomed in to a few minutes */
function timeTicks(seconds: number): (d: Date) => string {
  return seconds < 300
    ? (d) => `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
    : (d) => `${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

type XScale = { apply: (v: Date) => number; invert: (px: number) => Date };

export function PlotChart({ width, height, domain, marks, y, hover, onHover, onZoom, onReset }: Props) {
  const box = useRef<HTMLDivElement>(null);
  const x = useRef<XScale | null>(null);
  const [drag, setDrag] = useState<{ a: number; b: number } | null>(null);

  useEffect(() => {
    const el = box.current;
    if (!el || width <= 0) return;
    const chart = Plot.plot({
      width,
      height,
      marginLeft: MARGIN_LEFT,
      marginRight: MARGIN_RIGHT,
      marginTop: 6,
      marginBottom: 20,
      style: { fontSize: "11px" },
      x: { type: "time", domain: domain.map((s) => new Date(s * 1000)), label: null, tickFormat: timeTicks(domain[1] - domain[0]), ticks: Math.max(2, Math.floor(width / 110)) },
      y: { grid: true, label: null, ...y },
      marks,
    });
    el.querySelector("svg, figure")?.remove();
    el.prepend(chart);
    x.current = chart.scale("x") as unknown as XScale;
    return () => chart.remove();
  }, [width, height, domain[0], domain[1], marks, y]);

  const px = (clientX: number) => {
    const r = box.current!.getBoundingClientRect();
    return Math.min(width - MARGIN_RIGHT, Math.max(MARGIN_LEFT, clientX - r.left));
  };
  const time = (p: number) => (x.current ? x.current.invert(p).getTime() / 1000 : null);
  const hoverPx = hover !== null && x.current && hover >= domain[0] && hover <= domain[1]
    ? x.current.apply(new Date(hover * 1000))
    : null;

  /** A drag follows the mouse over the whole page: let go past the chart's edge and the range
   *  ends at the edge (at the end of a running run: the view follows the end). */
  const startDrag = (e: React.MouseEvent) => {
    if (e.button !== 0) return;
    e.preventDefault();
    const a = px(e.clientX);
    let b = a;
    setDrag({ a, b });
    const move = (ev: MouseEvent) => {
      b = px(ev.clientX);
      setDrag({ a, b });
    };
    const up = () => {
      removeEventListener("mousemove", move);
      removeEventListener("mouseup", up);
      setDrag(null);
      if (Math.abs(b - a) > 4) {
        const from = time(Math.min(a, b)), to = time(Math.max(a, b));
        if (from !== null && to !== null) onZoom(from, to);
      }
    };
    addEventListener("mousemove", move);
    addEventListener("mouseup", up);
  };

  return (
    <div
      ref={box}
      className="chart"
      style={{ width, height }}
      onMouseMove={(e) => onHover(time(px(e.clientX)))}
      onMouseLeave={() => onHover(null)}
      onMouseDown={startDrag}
      onDoubleClick={onReset}
    >
      {hoverPx !== null && <div className="hover" style={{ left: hoverPx }} />}
      {drag && <div className="brush" style={{ left: Math.min(drag.a, drag.b), width: Math.abs(drag.b - drag.a) }} />}
    </div>
  );
}
