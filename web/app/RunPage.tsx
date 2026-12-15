import { useEffect, useMemo, useState } from "react";
import type { RunMeta, Series, TargetInfo } from "../schema/api.ts";
import { segmentShort } from "../schema/files.ts";
import { api } from "./api.ts";
import { StateBadge } from "./RunList.tsx";
import { clock, ms, pct, span, startTime } from "./format.ts";
import { Timeline } from "./Timeline.tsx";
import { LossIntervals, LossPerHour } from "./Intervals.tsx";
import { significance } from "../analysis/timers.ts";
import { type View, useLive } from "./live.ts";
import { useDetails } from "./details.ts";
import { ProbesTab } from "./ProbesTab.tsx";
import { ProbeCharts } from "./ProbeCharts.tsx";
import { LoadTab, TestsTab } from "./TopicTabs.tsx";
import { TrendsTab } from "./TrendsTab.tsx";
import { RawTab } from "./RawTab.tsx";

const RANK_ONT = 1, RANK_HOP = 10, RANK_DEST = 100;

const TABS = [["overview", "Overview"], ["probes", "Probes"], ["tests", "Tests"], ["load", "Load"], ["trends", "Trends"], ["raw", "Raw"]] as const;
type Tab = (typeof TABS)[number][0];

/** the tab, kept in the URL (?tab=…) so a reload or a shared link opens it */
function useTab(): [Tab, (t: Tab) => void] {
  const read = (): Tab => {
    const t = new URLSearchParams(location.search).get("tab");
    return (TABS.find(([k]) => k === t)?.[0]) ?? "overview";
  };
  const [tab, set] = useState<Tab>(read);
  useEffect(() => {
    const on = () => set(read());
    addEventListener("popstate", on);
    return () => removeEventListener("popstate", on);
  }, []);
  return [tab, (t) => {
    const u = new URL(location.href);
    if (t === "overview") u.searchParams.delete("tab");
    else u.searchParams.set("tab", t);
    history.replaceState(null, "", u);
    set(t);
  }];
}

export function RunPage({ id }: { id: string }) {
  const [first, setFirst] = useState<RunMeta | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [view, setView] = useState<View>({ kind: "all" });
  const [bins, setBins] = useState(0);
  // the first meta comes by itself, so the page shows before the charts know their width;
  // a run without 2 rounds yet has no charts: its updates come at a default width
  const [tab, setTab] = useTab();
  // the Probes tab's charts need every probe's bins: only asked for there
  const live = useLive(id, view, bins || (first && first.rounds < 2 ? 1000 : 0), tab === "probes");
  const meta = live.meta ?? first;
  const det = useDetails(id, meta?.report?.at, true);

  useEffect(() => {
    const ac = new AbortController();
    setFirst(null);
    setError(null);
    setView({ kind: "all" });
    api.meta(id, ac.signal).then(setFirst, (e: Error) => ac.signal.aborted || setError(e.message));
    return () => ac.abort();
  }, [id]);

  // a run that stopped has no end to follow anymore: keep the range it showed last
  useEffect(() => {
    if (view.kind === "follow" && meta && meta.state !== "running") {
      setView({ kind: "range", from: meta.end - view.seconds, to: meta.end + meta.run.interval });
    }
  }, [meta?.state, view.kind]);

  const zoom = (from: number, to: number) => {
    const s = live.series;
    // dragged to the end of a running run: keep following the end with that width
    const atEnd = s && meta?.state === "running" && to >= s.runEnd - 2 * s.roundsPerBin * s.interval;
    setView(atEnd ? { kind: "follow", seconds: to - from } : { kind: "range", from, to });
  };

  return (
    <>
      <header className="top">
        <h1><a href="/">netdiag</a></h1>
        <span className="crumb">
          {meta ? `${startTime(meta.run.start)} · ${span(meta.end - meta.start)} · ${meta.run.link_label} ${meta.run.iface} · ${meta.run.setup} · every ${(meta.run.interval * 1000).toFixed(0)} ms` : id}
        </span>
        {meta && <StateBadge state={meta.state} />}
      </header>
      <main>
        {error && <div className="note">Can't read this run: {error}</div>}
        {meta && (
          <nav className="tabs">
            {TABS.map(([k, label]) => (
              <button key={k} className={tab === k ? "on" : ""} onClick={() => setTab(k)}>{label}</button>
            ))}
          </nav>
        )}
        {meta && tab !== "overview" && (
          !meta.report || !det.details
            ? <p className="muted">{det.error ? `Can't read the analysis: ${det.error}` : "Analyzing…"}</p>
            : tab === "probes" ? (
              <ProbesTab meta={meta} details={det.details}>
                {(order) => meta.rounds >= 2 && (
                  <ProbeCharts meta={meta} series={live.series} order={order} view={view} onZoom={zoom} onReset={() => setView({ kind: "all" })} onBins={setBins} />
                )}
              </ProbesTab>
            )
            : tab === "tests" ? <TestsTab meta={meta} />
            : tab === "load" ? <LoadTab meta={meta} details={det.details} />
            : tab === "trends" ? <TrendsTab charts={det.details.trends} />
            : <RawTab meta={meta} details={det.details} />
        )}
        {meta && tab === "overview" && <Overview meta={meta} series={live.series} />}
        {meta && tab === "overview" && meta.rounds >= 2 && (
          <Timeline
            meta={meta}
            series={live.series}
            error={live.error}
            view={view}
            onZoom={zoom}
            onReset={() => setView({ kind: "all" })}
            onBins={setBins}
            timerLoss={det.details?.timerLoss}
            timers={det.details?.intervals[0]?.found.filter((c) => significance(c) === 2).map((c) => c.period)}
          />
        )}
        {meta && tab === "overview" && det.details && live.series && (
          <>
            <LossPerHour tables={det.details.lossPerHour} keys={new Set((["icmp", "tcp", "udp"] as const).filter((k) => live.series!.groups[k].length))} />
            <LossIntervals views={det.details.intervals} />
          </>
        )}
        {meta && tab === "overview" && meta.rounds < 2 && <p className="muted">Waiting for the first probe rounds…</p>}
      </main>
    </>
  );
}

/** The loss of a group of targets: probes lost / sent, together (resent counts as lost). */
function groupLoss(ts: TargetInfo[]) {
  const sent = ts.reduce((a, t) => a + t.sent, 0);
  const lost = ts.reduce((a, t) => a + t.lost, 0);
  const resent = ts.reduce((a, t) => a + t.resent, 0);
  return { sent, pct: sent ? (100 * lost) / sent : null, resentPct: sent ? (100 * resent) / sent : null, n: ts.length };
}

function Tile({ label, value, sub, bad }: { label: string; value: string; sub?: string; bad?: boolean }) {
  return (
    <div className="tile">
      <div className="label">{label}</div>
      <div className={`value ${bad ? "loss" : ""}`}>{value}</div>
      {sub && <div className="sub">{sub}</div>}
    </div>
  );
}

function Overview({ meta, series }: { meta: RunMeta; series: Series | null }) {
  const main = meta.targets.filter((t) => !t.extra && !t.silent);
  const home = main.filter((t) => t.rank <= RANK_ONT && t.protocol === "icmp");
  const hops = main.filter((t) => t.rank >= RANK_HOP && t.rank < RANK_DEST && t.protocol === "icmp").sort((a, b) => a.rank - b.rank);
  const dest = main.filter((t) => t.rank === RANK_DEST);
  const r = meta.report;
  const v = r?.verdict;
  const tiles = useMemo(() => {
    const out: { label: string; value: string; sub?: string; bad?: boolean }[] = [];
    const add = (label: string, ts: TargetInfo[], tcp = false) => {
      if (!ts.length) return;
      const g = groupLoss(ts);
      out.push({
        label,
        value: pct(g.pct),
        sub: tcp && g.resentPct !== null
          ? `${pct(g.resentPct)} recovered by a resend · ${ts.length} targets`
          : ts.length === 1 ? ts[0]!.title : `${ts.length} targets`,
        bad: g.pct !== null && g.pct >= 0.5,
      });
    };
    add("home network", home);
    if (hops[0]) add("ISP's first router", [hops[0]]);
    add("internet, ping", dest.filter((t) => t.protocol === "icmp"));
    add("internet, TCP", dest.filter((t) => t.protocol === "tcp"), true);
    add("internet, UDP (DNS, STUN)", dest.filter((t) => t.protocol === "udp"));
    const rt = r?.realtime;
    if (rt && rt.rounds) {
      const iv = meta.run.interval;
      const hours = (rt.rounds / Math.max(1, rt.targets.length)) * iv / 3600;
      const freezes = Object.entries(rt.gaps).reduce((a, [k, n]) => a + (Number(k) * iv >= 0.1 ? n : 0), 0);
      out.push({
        label: "video call (lost or > 80 ms late)",
        value: pct((100 * rt.late80) / rt.rounds),
        sub: hours >= 0.1 ? `${(freezes / hours).toFixed(1)} freezes (≥ 100 ms) per hour` : undefined,
        bad: (100 * rt.late80) / rt.rounds >= 0.5,
      });
    }
    const ok = meta.streams.filter((s) => !s.error);
    if (ok.length) {
      const losses = ok.map((s) => {
        const lost = (s.lost ?? 0) + (s.up_lost ?? 0), sent = (s.packets ?? 0) + (s.up_packets ?? 0);
        return sent ? (100 * lost) / sent : 0;
      }).sort((a, b) => a - b);
      out.push({
        label: "stream tests, loss",
        value: pct(losses[losses.length >> 1]!),
        sub: `median of ${ok.length} tests · worst ${pct(losses[losses.length - 1]!)}`,
      });
    }
    return out;
  }, [meta]);

  return (
    <section>
      {v ? (
        <p className="verdict">
          Loss starts between <b>{v.from}</b> and <b>{v.to}</b>: {pct(v.loss_before)} before, <span className="loss">{pct(v.loss_after)}</span> from there on
          {" "}→ <b>{segmentShort(v.segment, meta.run.setup)}</b>
        </p>
      ) : r ? (
        <p className="verdict muted">
          {r.live ? "Too early to tell where the loss starts." : "No clear place where the loss starts."}
        </p>
      ) : (
        <p className="verdict muted">Analyzing…</p>
      )}
      {r?.live && (
        <p className="muted">
          Results so far, over the first {span(r.rounds * meta.run.interval)}: worked out again every 15 s while the run goes on.
        </p>
      )}
      {meta.sleep && (
        <div className="note">The Mac slept from {clock(meta.sleep.asleep)} to {clock(meta.sleep.awake)}: the run stopped there.</div>
      )}
      {!!r?.misread && (
        <div className="note">This Mac was too busy to read {r.misread} replies in time: ping loss is overstated.</div>
      )}
      <div className="tiles">
        {tiles.map((t) => <Tile key={t.label} {...t} />)}
        {hops[0] && (() => {
          const fromReport = r?.targets.find((t) => t.name === hops[0]!.name)?.p50;
          return fromReport != null
            ? <Tile label="latency to the ISP's first router" value={ms(fromReport)} sub="median" />
            : <Tile label="latency to the ISP's first router" value={ms(medianOf(series?.latP50))} sub="median of the chart's bins" />;
        })()}
      </div>
      {(meta.events || r?.timers?.length) && (
        <p className="muted" style={{ marginTop: 10 }}>
          {meta.events && (
            <>
              Loss events: {Object.entries(meta.events.loss).sort((a, b) => b[1] - a[1]).map(([seg, n]) => `${n}× ${segmentShort(seg, meta.run.setup)}`).join(" · ") || "none"}
              {meta.events.spike ? ` · ${meta.events.spike} latency spikes` : ""}
            </>
          )}
          {r?.timers?.length ? (
            <>
              <br />
              Regular loss: every {r.timers.map((x) => `${x.period} s (${Math.round((100 * x.hits) / Math.max(1, x.cycles))}% of cycles)`).join(", ")}
            </>
          ) : null}
        </p>
      )}
    </section>
  );
}


function medianOf(v: (number | null)[] | undefined): number | null {
  const x = (v ?? []).filter((a): a is number => a !== null).sort((a, b) => a - b);
  return x.length ? x[x.length >> 1]! : null;
}
