const pad = (n: number) => String(n).padStart(2, "0");

/** "Sun 13.12. 21:36", like the terminal's run list */
export function startTime(t: number): string {
  const d = new Date(t * 1000);
  const day = d.toLocaleDateString("en-GB", { weekday: "short" });
  return `${day} ${pad(d.getDate())}.${pad(d.getMonth() + 1)}. ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function clock(t: number, seconds = true, tenths = false): string {
  const d = new Date(t * 1000);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}` + (seconds ? `:${pad(d.getSeconds())}` : "")
    + (tenths ? `.${Math.floor(d.getMilliseconds() / 100)}` : "");
}

/** fmt_span() in netdiag.py */
export function span(sec: number): string {
  if (sec < 60) return `${sec.toFixed(0)} s`;
  if (sec < 3600) return `${(sec / 60).toFixed(0)} min`;
  return `${Math.floor(sec / 3600)} h ${pad(Math.floor((sec % 3600) / 60))} min`;
}

export const pct = (x: number | null | undefined, digits = 2): string =>
  x === null || x === undefined || Number.isNaN(x) ? "–" : `${x.toFixed(digits)}%`;

export const ms = (x: number | null | undefined): string =>
  x === null || x === undefined ? "–" : `${x < 10 ? x.toFixed(1) : x.toFixed(0)} ms`;
