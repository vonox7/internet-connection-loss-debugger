import { expect, test } from "bun:test";
import { addLog, addProbe, emptyRun, groups } from "../analysis/model.ts";
import { series } from "../analysis/bins.ts";
import type { RunJson } from "../schema/files.ts";

function makeRun(n: number, lost: (r: number, target: number) => boolean) {
  const run: RunJson = {
    version: 3, start: 1000, interval: 0.1, link: "ethernet", link_label: "Ethernet/LAN", iface: "en0", setup: "router",
    targets: [
      { name: "home-router", addr: "192.168.1.1", rank: 0, hop: 1 },
      { name: "hop2-isp", addr: "100.65.0.2", rank: 12, hop: 2 },
      { name: "1.1.1.1", addr: "1.1.1.1", rank: 100 },
      { name: "1.1.1.1:80", addr: "1.1.1.1", rank: 100, port: 80 },
    ],
  };
  const d = emptyRun(run);
  for (let r = 0; r < n; r++) {
    addProbe(d, { t: 1000 + r * 0.1, rtt: run.targets.map((t, i) => (lost(r, i) ? null : t.port && r % 50 === 0 ? { resent: 300 } : 10 + (r % 5))) });
  }
  return d;
}

test("every bin holds the same whole number of rounds, lined up with the first round", () => {
  const d = makeRun(1000, () => false);
  const g = groups(d.targets, new Set());
  const s = series(d, g, { bins: 300 });
  expect(s.roundsPerBin).toBe(4);
  expect(s.rounds.slice(0, -1).every((n) => n === 4)).toBe(true);
  // a zoomed range starts on the same grid as the whole run
  const z = series(d, g, { from: 1000 + 13.3, to: 1000 + 40, bins: 100 });
  const firstRound = Math.round((z.t0[0]! - 1000) / 0.1);
  expect(firstRound % z.roundsPerBin).toBe(0);
});

test("loss shares per protocol, outages, latency", () => {
  // round 7: both ISP-side pings lost; round 8: only the destination
  const d = makeRun(20, (r, i) => (r === 7 && (i === 1 || i === 2)) || (r === 8 && i === 2));
  const s = series(d, groups(d.targets, new Set()), { bins: 2 });
  expect(s.roundsPerBin).toBe(10);
  expect(s.groups.icmp).toEqual(["hop2-isp", "1.1.1.1"]);
  // bin 0: (2 + 1) of 2 targets in 10 rounds = 15%
  expect(s.icmp[0]).toBeCloseTo(15);
  expect(s.outages).toEqual([1, 0]);
  // resent in round 0 and... none in 10–19 (every 50th round)
  expect(s.tcpResent[0]).toBeCloseTo(10);
  expect(s.tcpResent[1]).toBe(0);
  expect(s.latMin[0]).toBe(10);
  expect(s.latMax[0]).toBe(14);
});

test("loss during a stream test is counted apart from the quiet line's", () => {
  const d = makeRun(100, (r, i) => r >= 20 && r < 30 && i === 1);
  addLog(d, { type: "stream", start: 1002, end: 1002.7, server: "s", addr: "a", rate_mbps: 10, secs: 10, packets: 1, lost: 0,
    loss_pct: 0, jitter_ms: 0, worst_100ms_pct: 0, glitches: 0, error: "", dir: "down", got_mbps: 10,
    up_packets: null, up_lost: null, up_loss_pct: null, up_jitter_ms: null, up_got_mbps: null });
  const s = series(d, groups(d.targets, new Set()), { bins: 10 });
  // the window covers 1002 … 1003.0 (end + 0.3 s): rounds 20–29
  expect(s.quiet[2]).toBe(0);
  expect(s.icmp[2]).toBe(0);
  // hop2-isp, 1 of the 2 ISP-side pings, lost in all 10 rounds: 50% of the bin's probes
  expect(s.icmpLoad[2]).toBeCloseTo(50);
  expect(s.icmpLoad[1]).toBe(0);
  expect(s.quiet[1]).toBe(10);
});
