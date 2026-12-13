// The Tests and Load tabs: per topic its explanation and the analysis's verdicts
// (comparisons in netdiag.py); Load also has the quiet vs load table and the stream tests.

import type { RunDetailsResponse, RunMeta } from "../schema/api.ts";
import { TEST_TOPICS, TOPICS } from "./topics.ts";
import { clock, pct } from "./format.ts";

const DIR_ARROW: Record<string, string> = { down: "↓", up: "↑", both: "↕" };

/** A verdict: what was measured, then the conclusion; "no clear difference" in grey, so the
 *  findings stand out. */
function VerdictLine({ text }: { text: string }) {
  const i = text.indexOf(" → no clear difference");
  return (
    <p className="verdict-line">
      → {i < 0 ? text : <>{text.slice(0, i)}<span className="faint">{text.slice(i)}</span></>}
    </p>
  );
}

function Topic({ title, texts, children }: { title: string; texts: string[]; children?: React.ReactNode }) {
  if (!texts.length && !children) return null;
  return (
    <div className="topic">
      <h3>{title}</h3>
      {TOPICS[title] && <p className="why">{TOPICS[title]}</p>}
      {texts.map((t, i) => <VerdictLine key={i} text={t} />)}
      {children}
    </div>
  );
}

const textsOf = (meta: RunMeta, topic: string) => (meta.report?.comparisons ?? []).filter(([t]) => t === topic).map(([, x]) => x);

export function TestsTab({ meta }: { meta: RunMeta }) {
  const extra = meta.targets.some((t) => t.extra);
  return (
    <section>
      <p className="muted">
        What kind of loss is it? Each test probes the same path in two or more ways and says whether they differ clearly (more than chance would
        explain).{extra ? "" : " The extra probes (packet size, marking, IPv6) were off in this run (--no-extra)."}
      </p>
      {TEST_TOPICS.map((t) => <Topic key={t} title={t} texts={textsOf(meta, t)} />)}
    </section>
  );
}

export function LoadTab({ meta, details }: { meta: RunMeta; details: RunDetailsResponse }) {
  const { groups, rows } = details.load;
  const streams = [...meta.streams].reverse();
  const cell = (c: (typeof rows)[number]["cells"][number]) => {
    if (!c) return [<td key="l" className="num">–</td>, <td key="m" />];
    const sign = (v: number | null) => (v === null ? "" : `${v >= 0 ? "+" : ""}${v}`);
    return [
      <td key="l" className={`num ${c.worse ? "loss" : ""}`}>{pct(c.lossPct)}</td>,
      <td key="m" className="num muted">{c.p50 === null ? "" : `${sign(c.p50)}/${sign(c.p95)}`}</td>,
    ];
  };
  return (
    <section>
      <p className="muted">What do calls and games see, and does traffic make it worse?</p>
      <Topic title="Real-time" texts={textsOf(meta, "Real-time")} />
      <Topic title="Quiet vs load" texts={textsOf(meta, "Quiet vs load")}>
        {rows.length > 0 && (
          <table className="grid" style={{ marginTop: 6 }}>
            <thead>
              <tr>
                <th />
                <th className="num">rounds</th>
                {groups.map((g) => <th key={g} colSpan={2} className="num">{g}</th>)}
              </tr>
              <tr>
                <th />
                <th />
                {groups.map((g) => [<th key={`${g}l`} className="num">loss</th>, <th key={`${g}m`} className="num">+ms p50/p95</th>])}
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.key}>
                  <td>{`${DIR_ARROW[r.key.split(" ")[0]!] ?? ""} ${r.key}`.trim()}</td>
                  <td className="num">{r.rounds}</td>
                  {r.cells.flatMap(cell)}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Topic>
      {meta.streams.length || meta.loadWindows.length ? (
        <Topic title="Stream test" texts={textsOf(meta, "Stream test")}>
          <table className="grid" style={{ marginTop: 6 }}>
            <thead>
              <tr>
                <th>time</th><th>server</th><th>load</th>
                <th className="num">↓ lost</th><th className="num">worst 100 ms</th><th className="num">jitter</th><th className="num">got</th>
                <th className="num">↑ lost</th><th className="num">jitter</th><th className="num">got</th>
              </tr>
            </thead>
            <tbody>
              {streams.map((r, i) => r.error ? (
                <tr key={i} className="dim"><td>{clock(r.start)}</td><td colSpan={9}>no test: {r.error}</td></tr>
              ) : (
                <tr key={i}>
                  <td>{clock(r.start)}</td>
                  <td>{r.server}</td>
                  <td>{DIR_ARROW[r.dir ?? "down"]} {r.rate_mbps} Mbit/s, {r.secs} s</td>
                  {r.packets ? (
                    <>
                      <td className={`num ${(r.loss_pct ?? 0) >= 0.5 ? "loss" : ""}`}>{pct(r.loss_pct)}</td>
                      <td className="num">{pct(r.worst_100ms_pct, 1)}</td>
                      <td className="num">{r.jitter_ms?.toFixed(2)} ms</td>
                      <td className="num">{r.got_mbps?.toFixed(1) ?? ""}</td>
                    </>
                  ) : <><td /><td /><td /><td /></>}
                  {r.up_packets ? (
                    <>
                      <td className={`num ${(r.up_loss_pct ?? 0) >= 0.5 ? "loss" : ""}`}>{pct(r.up_loss_pct)}</td>
                      <td className="num">{r.up_jitter_ms?.toFixed(2)} ms</td>
                      <td className="num">{r.up_got_mbps?.toFixed(1) ?? ""}</td>
                    </>
                  ) : <><td /><td /><td /></>}
                </tr>
              ))}
            </tbody>
          </table>
          <p className="faint">got: Mbit/s that arrived; worst 100 ms: the share lost in the worst 100 ms of the downstream.</p>
        </Topic>
      ) : (
        <div className="topic">
          <h3>Stream test</h3>
          <p className="faint">Off: no iperf3 (brew install iperf3), no server answered, or --no-stream.</p>
        </div>
      )}
    </section>
  );
}
