// The live connection of a run page: Server-Sent Events with the run's meta and its chart
// series, then only what changes. Reconnects when the view or the chart's width changes; the
// server ends it once the run is finished and its report is in.

import { useEffect, useState } from "react";
import type { RunMeta, Series } from "../schema/api.ts";
import { mergeSeries } from "../analysis/bins.ts";

/** What the charts show: the whole run, the last `seconds` (moving along while the run
 *  goes), or a fixed range. */
export type View = { kind: "all" } | { kind: "follow"; seconds: number } | { kind: "range"; from: number; to: number };

export function useLive(id: string, view: View, bins: number, probes = false) {
  const [meta, setMeta] = useState<RunMeta | null>(null);
  const [series, setSeries] = useState<Series | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [connected, setConnected] = useState(false);

  useEffect(() => {
    setMeta(null);
    setSeries(null);
  }, [id]);

  useEffect(() => {
    if (bins <= 0) return;
    const q = new URLSearchParams({ bins: String(Math.round(bins)) });
    if (probes) q.set("probes", "1");
    if (view.kind === "follow") q.set("follow", String(view.seconds));
    if (view.kind === "range") {
      q.set("from", String(view.from));
      q.set("to", String(view.to));
    }
    let es: EventSource | null = null;
    // the width settles while the window is being resized: connect once it rests
    const timer = setTimeout(() => {
      es = new EventSource(`/api/runs/${id}/live?${q}`);
      es.onopen = () => setConnected(true);
      es.onerror = () => setConnected(false);
      es.addEventListener("meta", (e) => setMeta(JSON.parse(e.data) as RunMeta));
      es.addEventListener("series", (e) => {
        setSeries(JSON.parse(e.data) as Series);
        setError(null);
      });
      es.addEventListener("patch", (e) => {
        const p = JSON.parse(e.data) as { b0: number; series: Series };
        setSeries((old) => (old ? mergeSeries(old, p.series, p.b0) : p.series));
      });
      es.addEventListener("error", (e) => {
        const data = (e as MessageEvent).data as string | undefined;
        if (data) setError((JSON.parse(data) as { error: string }).error);
      });
      es.addEventListener("done", () => {
        es?.close();
        setConnected(false);
      });
    }, 120);
    return () => {
      clearTimeout(timer);
      es?.close();
    };
  }, [id, bins, probes, view.kind, view.kind === "follow" ? view.seconds : 0, view.kind === "range" ? view.from : 0, view.kind === "range" ? view.to : 0]);

  return { meta, series, error, connected };
}
