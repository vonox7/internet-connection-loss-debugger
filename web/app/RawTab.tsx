// The Raw tab: routes and markings of the replies, and this Mac (its traffic, how well it kept
// up with the measuring, its clock): the TUI's Raw view.

import type { RunDetailsResponse, RunMeta } from "../schema/api.ts";
import { clock } from "./format.ts";
import { TrendCharts } from "./TrendsTab.tsx";

const verdict = (meta: RunMeta, topic: string) => meta.report?.comparisons?.find(([t]) => t === topic)?.[1];

export function RawTab({ meta, details }: { meta: RunMeta; details: RunDetailsResponse }) {
  const { routes, traffic, quality, statusRuns } = details.raw;
  const routesText = verdict(meta, "Routes"), measurement = verdict(meta, "Measurement"), macClock = verdict(meta, "Mac clock");
  return (
    <section>
      <h2>Routes and markings of the replies</h2>
      {routesText && <p className="verdict-line">→ {routesText}</p>}
      <table className="grid">
        <thead>
          <tr><th>ping target</th><th className="num">reply TTL</th><th>changes (a change = a new route)</th><th>reply marking (TOS)</th></tr>
        </thead>
        <tbody>
          {routes.map((r) => {
            const total = r.tos.reduce((a, [, n]) => a + n, 0);
            return (
              <tr key={r.name}>
                <td>{r.name}</td>
                <td className="num">{r.ttl ?? "–"}</td>
                <td className={r.changes ? "warn" : "faint"}>{r.changes ? `${r.changes}× changed, last ${clock(r.lastChange!, false)}` : "none"}</td>
                <td className="muted">
                  {r.tos.length ? r.tos.map(([k, n]) => `0x${k.toString(16).padStart(2, "0")}${r.tos.length > 1 ? ` ${((100 * n) / Math.max(1, total)).toFixed(0)}%` : ""}`).join(" ") : "–"}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      <h2>This Mac</h2>
      {traffic && (
        <p className="verdict-line">
          Own traffic, last 10 s of the run: {traffic.down.toFixed(0)} kbit/s down, {traffic.up.toFixed(0)} kbit/s up (without the probes'{" "}
          {traffic.own.toFixed(0)}) · interface input errors during the run: {traffic.inputErrors}
        </p>
      )}
      {measurement && <p className="verdict-line">→ whole run: {measurement}</p>}
      {macClock && <p className="verdict-line">→ clock {macClock}</p>}
      {quality && (
        <p className="verdict-line">
          Measurement, last 5 min: worst send delay {quality.sendMs.toFixed(0)} ms, worst read delay {quality.readMs.toFixed(0)} ms, {quality.misread}{" "}
          replies read too late
        </p>
      )}
      {statusRuns > 0 && <p className="verdict-line">--status-cmd ran {statusRuns}× (log.jsonl)</p>}
      {meta.traceroute && (
        <>
          <h2>Traceroute at the start</h2>
          <pre className="muted" style={{ margin: 0 }}>{meta.traceroute}</pre>
        </>
      )}
      <h2>Over the run</h2>
      <TrendCharts charts={details.trends} parts={["raw"]} />
    </section>
  );
}
