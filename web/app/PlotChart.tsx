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
      x: { type: "time", domain: domain.map((s) => new Date(s * 1000)), label: null, tickFormat: timeTicks(domain[1] - domain[0]) },
      y: { grid: true, label: null, ...y },
      marks,
    });
    el.querySelector("svg, figure")?.remove();
    el.prepend(chart);
    x.current = chart.scale("x") as unknown as XScale;
    return () => chart.remove();
  }, [width, height, domain[0], domain[1], marks, y]);

  const px = (e: React.MouseEvent) => {
    const r = box.current!.getBoundingClientRect();
    return Math.min(width - MARGIN_RIGHT, Math.max(MARGIN_LEFT, e.clientX - r.left));
  };
  const time = (p: number) => (x.current ? x.current.invert(p).getTime() / 1000 : null);
  const hoverPx = hover !== null && x.current && hover >= domain[0] && hover <= domain[1]
    ? x.current.apply(new Date(hover * 1000))
    : null;

  return (
    <div
      ref={box}
      className="chart"
      style={{ width, height }}
      onMouseMove={(e) => {
        const p = px(e);
        onHover(time(p));
        if (drag) setDrag({ ...drag, b: p });
      }}
      onMouseLeave={() => {
        onHover(null);
        setDrag(null);
      }}
      onMouseDown={(e) => {
        if (e.button === 0) setDrag({ a: px(e), b: px(e) });
      }}
      onMouseUp={() => {
        if (drag && Math.abs(drag.b - drag.a) > 4) {
          const a = time(Math.min(drag.a, drag.b)), b = time(Math.max(drag.a, drag.b));
          if (a !== null && b !== null) onZoom(a, b);
        }
        setDrag(null);
      }}
      onDoubleClick={onReset}
    >
      {hoverPx !== null && <div className="hover" style={{ left: hoverPx }} />}
      {drag && <div className="brush" style={{ left: Math.min(drag.a, drag.b), width: Math.abs(drag.b - drag.a) }} />}
    </div>
  );
}
