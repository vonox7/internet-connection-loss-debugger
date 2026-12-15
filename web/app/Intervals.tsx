// Below the loss over time, as the TUI's Timeline view: the loss per hour (ping split into
// the regular timers and the random rest) and the regular loss intervals found.

import { Fragment } from "react";
import type { Candidate, IntervalView } from "../analysis/timers.ts";
import { significance } from "../analysis/timers.ts";
import type { HourRow, HourTable } from "../analysis/overtime.ts";
import { clock, pct } from "./format.ts";
import { LOSS, OTHER_TIMER, RESENT, TIMER } from "./Timeline.tsx";

const TITLES = { icmp: "ICMP (ping)", tcp: "TCP (handshakes)", udp: "UDP (DNS, STUN: like calls, games)" };

function rowColor(r: HourRow): string | null {
  if (r.kind === "random" || r.kind === "lost") return LOSS;
  if (r.kind === "resent") return RESENT;
  if (r.kind === "timer" && r.k !== undefined) return r.k ? OTHER_TIMER : TIMER;
  return null;
}

export function LossPerHour({ tables, keys }: { tables: HourTable[]; keys: Set<string> }) {
  const shown = tables.filter((t) => keys.has(t.key));
  if (!shown.length) return null;
  // the same hours for every protocol: one table, a section each
  const hours = shown[0]!.hours;
  return (
    <section>
      <h2>Loss per hour</h2>
      <p className="muted">ISP side, quiet line only: % of the probes lost{shown.some((t) => t.rows.some((r) => r.kind === "timer")) ? "; split into the losses at a regular timer's moment and the random rest" : ""}.</p>
      <table className="grid hour-table">
        <thead>
          <tr>
            <th />
            <th className="num total-col">whole run</th>
            {hours.map((h) => <th key={h} className="num">{clock(h, false)}</th>)}
          </tr>
        </thead>
        <tbody>
          {shown.map((t) => (
            <Fragment key={t.key}>
              <tr className="section"><td colSpan={hours.length + 2}>{TITLES[t.key]}</td></tr>
              {t.rows.map((r) => {
                const c = r.kind === "loss" && t.rows.length === 1 ? LOSS : rowColor(r);
                return (
                  <tr key={r.label} className={r.kind === "loss" ? "total" : ""}>
                    <td>
                      <i className="swatch" style={c ? { background: c } : undefined} />
                      <span className={r.maybe ? "warn" : ""}>{r.label}{r.maybe ? " (maybe)" : ""}</span>
                    </td>
                    <td className="num total-col">{pct(r.total)}</td>
                    {r.values.map((v, i) => <td key={i} className="num">{pct(v)}</td>)}
                  </tr>
                );
              })}
            </Fragment>
          ))}
        </tbody>
      </table>
    </section>
  );
}

const pad = (n: number, w = 2) => String(n).padStart(w, "0");

/** moment_text() in netdiag.py: when in its cycle a timer hits */
function momentText(P: number, phase: number, start: number): string {
  const mod = (a: number, b: number) => ((a % b) + b) % b;
  const sec = (x: number) => `:${mod(x, 60).toFixed(2).padStart(5, "0")}`;
  if (P === 1) {
    const frac = mod(phase, 1).toFixed(2).slice(1);
    return `at :00${frac}, :01${frac}, :02${frac}, …`;
  }
  if (60 % P === 0 && P >= 30) return "at " + Array.from({ length: 60 / P }, (_, k) => sec(phase + k * P)).join(" and ") + " of every minute";
  if (60 % P === 0) {
    const p = mod(phase, P);
    return `at ${sec(p)}, ${sec(p + P)}, ${sec(p + 2 * P)}, …`;
  }
  const t = start + mod(phase - start, P);
  const d = new Date(t * 1000);
  return `first at ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(Math.floor((t % 1) * 100))}, then every ${P} s`;
}

/** odds() in netdiag.py: a probability as "1 in N" with a readable N */
function odds(p: number): string {
  if (p >= 0.5) return "likely luck";
  if (p < 1e-12) return "1 in over a trillion";
  const n = 1 / p;
  for (const [limit, word] of [[1e12, "trillion"], [1e9, "billion"], [1e6, "million"]] as const) {
    if (n >= limit) return limit === 1e12 ? "1 in over a trillion" : `1 in ${(n / limit).toFixed(0)} ${word}`;
  }
  const step = 10 ** Math.max(0, Math.floor(Math.log10(n)) - 1);    // two significant digits
  return `1 in ${(Math.round(n / step) * step).toLocaleString("en-US").replace(/,/g, " ")}`;
}

const RESULT = [["statistically not significant", "faint"], ["possibly significant", "warn"], ["statistically significant", "loss"]] as const;

function drift(c: Candidate): string {
  const d = c.drift;
  return d === null || d === undefined ? "-" : d === 0 ? "none" : `${d * 1000 >= 0 ? "+" : ""}${(d * 1000).toFixed(0)} ms/h`;
}

export function LossIntervals({ views }: { views: IntervalView[] }) {
  if (!views.length) return null;
  return (
    <section>
      <h2>Regular loss intervals</h2>
      <p className="muted">
        A timer somewhere (a router's, the ISP's) that loses probes at the same moment of every cycle, tested against random loss.
      </p>
      {views.map((v) => {
        const sig = v.found.filter((c) => significance(c) === 2).length;
        const maybe = v.found.filter((c) => significance(c) === 1).length;
        const summary = !v.found.length ? "not enough losses to test yet"
          : sig || maybe ? [sig && `${sig} statistically significant interval${sig !== 1 ? "s" : ""}`, maybe && `${maybe} possibly significant`].filter(Boolean).join(", ")
          : `nothing statistically significant (best guess${v.label === "whole run" ? "es" : ""} below)`;
        const lo = v.interval <= 0.2 ? 1 : 5, hi = Math.floor(Math.min(300, (v.end - v.start) / 3));
        const checked = hi >= lo && v.losses >= 4 ? `intervals ${lo}–${hi} s checked` : "nothing checked yet";
        return (
          <div key={v.label} className="interval-view">
            <div><b>{v.label}: {v.losses} losses in {((v.end - v.start) / 60).toFixed(1)} min</b> <span className="muted">· {checked} ·</span> {summary}</div>
            {v.found.length > 0 && (
              <div>
                <table className="grid">
                  <thead>
                    <tr>
                      <th className="num">every</th><th>when</th><th className="num">spread</th><th>drift</th>
                      <th className="num">seen</th><th className="num">expected</th><th>chance it's just luck</th><th>result</th>
                    </tr>
                  </thead>
                  <tbody>
                    {v.found.map((c) => {
                      const [label, cls] = RESULT[significance(c)];
                      return (
                        <tr key={c.period}>
                          <td className="num">{c.period} s</td>
                          <td>{momentText(c.period, c.phase, v.start)}</td>
                          <td className="num">{(c.spread * 1000).toFixed(0)} ms</td>
                          <td>{drift(c)}</td>
                          <td className="num">{c.hits} of {c.cycles}</td>
                          <td className="num">{c.expected >= 1 ? `~${c.expected.toFixed(0)}` : "<1"}</td>
                          <td>{odds(c.p_adj)}</td>
                          <td className={cls}>{label}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        );
      })}
      <p className="muted">
        chance it's just luck: how likely that many hits would be from random loss · spread: how close together the losses at its moment are · drift: how fast that moment moves (a device clock running fast or slow) ·
        seen: cycles with a loss at that moment · expected: the same, if the losses were random
      </p>
    </section>
  );
}
