// Live updates: a chart that gets the whole series once and then only the patches must end
// up with exactly the series it would get by asking for everything again.
import { expect, test } from "bun:test";
import { addLog, addProbe, emptyRun, groups } from "../analysis/model.ts";
import { type BinPlan, type Series, bins, mergeSeries, nextUpdate, plan } from "../analysis/bins.ts";
import type { RunJson } from "../schema/files.ts";

const run: RunJson = {
  version: 3, start: 1000, interval: 0.1, link: "wifi", link_label: "Wi-Fi", iface: "en0", setup: "router",
  targets: [
    { name: "home-router", addr: "192.168.1.1", rank: 0, hop: 1 },
    { name: "hop2-isp", addr: "100.65.0.2", rank: 12, hop: 2 },
    { name: "1.1.1.1", addr: "1.1.1.1", rank: 100 },
    { name: "1.1.1.1:80", addr: "1.1.1.1", rank: 100, port: 80 },
  ],
};

function grow(d: ReturnType<typeof emptyRun>, upto: number) {
  for (let r = d.t.length; r < upto; r++) {
    // some loss, some resends, latency that changes with the round
    addProbe(d, { t: 1000 + r * 0.1, rtt: run.targets.map((t, i) =>
      (r * 7 + i * 13) % 97 === 0 ? null : t.port && r % 31 === 0 ? { resent: 300 } : 5 + ((r * i) % 11)) });
  }
}

type View = { from?: number; to?: number; bins: number };

/** The server's loop for one connection, and the client's merging. */
function simulate(views: (d: ReturnType<typeof emptyRun>) => View, steps: number[], onStep?: (d: ReturnType<typeof emptyRun>, n: number) => void, probes = false) {
  const d = emptyRun(run);
  let last: (BinPlan & { shape: string }) | null = null;
  let client: Series | null = null;
  let patches = 0, fulls = 0;
  for (const n of steps) {
    grow(d, n);
    onStep?.(d, n);
    const g = groups(d.targets, new Set());
    const shape = `${d.windows.length}|${d.pendingStream?.[0] ?? ""}`;
    const p = { ...plan(d, views(d)), shape };
    const u = nextUpdate(last, p);
    if (u?.kind === "series") { client = bins(d, g, p.k, p.b0, p.b1, probes); fulls++; }
    else if (u?.kind === "patch") { client = mergeSeries(client!, bins(d, g, p.k, u.from, p.b1, probes), p.b0); patches++; }
    last = p;
    const want = bins(d, g, p.k, p.b0, p.b1, probes);
    expect(client!).toEqual(want);
  }
  return { patches, fulls };
}

const steps = Array.from({ length: 60 }, (_, i) => 50 + i * 7);

test("whole run: patches add up to the full series (and k grows now and then)", () => {
  const { patches, fulls } = simulate(() => ({ bins: 40 }), steps);
  expect(patches).toBeGreaterThan(10);
  expect(fulls).toBeGreaterThan(1);
});

test("following the last 20 s: the window moves along", () => {
  const { patches } = simulate((d) => {
    const end = d.t.view()[d.t.length - 1]!;
    return { from: end - 20, to: end, bins: 100 };
  }, steps);
  expect(patches).toBeGreaterThan(10);
});

test("a fixed range in the past: nothing to send once it's complete", () => {
  const { fulls } = simulate(() => ({ from: 1001, to: 1003, bins: 50 }), steps);
  expect(fulls).toBe(1);
});

test("a stream test starting and ending redraws everything", () => {
  let started = false, ended = false;
  const { fulls } = simulate(() => ({ bins: 40 }), steps, (d, n) => {
    if (n > 150 && !started) { addLog(d, { type: "stream_start", t: 1000 + (n - 20) * 0.1, until: 1000 + (n + 200) * 0.1, load: "down 10 Mbit/s" }); started = true; }
    else if (n > 300 && !ended) {
      addLog(d, { type: "stream", start: 1000 + 130 * 0.1, end: 1000 + 160 * 0.1, server: "s", addr: "a", rate_mbps: 10, secs: 10, packets: 1, lost: 0,
        loss_pct: 0, jitter_ms: 0, worst_100ms_pct: 0, glitches: 0, error: "", dir: "down", got_mbps: 10,
        up_packets: null, up_lost: null, up_loss_pct: null, up_jitter_ms: null, up_got_mbps: null });
      ended = true;
    }
  });
  expect(fulls).toBeGreaterThanOrEqual(3);
});

test("every probe's bins (the Probes tab): patches add up too, whole run and following", () => {
  const whole = simulate(() => ({ bins: 40 }), steps, undefined, true);
  expect(whole.patches).toBeGreaterThan(10);
  const follow = simulate((d) => {
    const end = d.t.view()[d.t.length - 1]!;
    return { from: end - 20, to: end, bins: 100 };
  }, steps, undefined, true);
  expect(follow.patches).toBeGreaterThan(10);
});

test("a probe's bins: lost and resent in % of its probes, latency over its answers", () => {
  const d = emptyRun(run);
  for (let r = 0; r < 10; r++) {
    // the TCP probe: lost in round 0, resent in rounds 1 and 2, else 20 + r ms
    addProbe(d, { t: 1000 + r * 0.1, rtt: [1, 2, 3, r === 0 ? null : r < 3 ? { resent: 300 } : 20 + r] });
  }
  const s = bins(d, groups(d.targets, new Set()), 10, 0, 1, true);
  expect(s.probes![3]).toEqual({ lost: [10], resent: [20], lostLoad: [0], resentLoad: [0], min: [23], p50: [26], max: [29] });
  expect(s.probes![0]).toEqual({ lost: [0], resent: [0], lostLoad: [0], resentLoad: [0], min: [1], p50: [1], max: [1] });
});
