// A stream test that runs longer than its saved guess (stream_start's `until`: test length +
// 25 s; a slow server can take a minute and more). While it runs, a live analysis must count
// its rounds as loaded until its result comes in, as one pass over the finished run does.
// Before, the rounds after the guess counted as quiet line: netdiag.py's terminal then drew a
// minute with 1712% loss (its losses, divided by the 1 quiet round the real window left).
import { expect, test } from "bun:test";
import { addLog, addProbe, emptyRun } from "../analysis/model.ts";
import { Tracker } from "../analysis/tracker.ts";
import type { RunJson } from "../schema/files.ts";

const run: RunJson = {
  version: 3, start: 1000, interval: 0.1, link: "ethernet", link_label: "Ethernet", iface: "en0", setup: "router",
  targets: [
    { name: "home-router", addr: "192.168.1.1", rank: 0, hop: 1 },
    { name: "hop2-isp", addr: "100.65.0.2", rank: 12, hop: 2 },
    { name: "1.1.1.1", addr: "1.1.1.1", rank: 100 },
    { name: "8.8.8.8", addr: "8.8.8.8", rank: 100 },
  ],
};

const TEST_START = 1030, GUESS = 1065, TEST_END = 1080; // the test runs 15 s past its guess
const N = 1200;
const tOf = (n: number) => run.start + n * run.interval;

/** under the test's load every 5th round loses all ISP-side probes; else now and then one */
function rtt(n: number): (number | null)[] {
  const t = tOf(n);
  const loaded = t >= TEST_START && t < TEST_END;
  return run.targets.map((x, i) =>
    (i > 0 && loaded && n % 5 === 0) || (n % 97 === i * 7) ? null : x.rank === 0 ? 1 : 10);
}

const streamStart = { type: "stream_start", t: TEST_START, until: GUESS, load: "down 30 Mbit/s" } as const;
const streamResult = {
  type: "stream", start: TEST_START, end: TEST_END, server: "s", addr: "a", rate_mbps: 30, secs: 10, packets: 1, lost: 0,
  loss_pct: 0, jitter_ms: 0, worst_100ms_pct: 0, glitches: 0, error: "", dir: "down", got_mbps: 30,
  up_packets: null, up_lost: null, up_loss_pct: null, up_jitter_ms: null, up_got_mbps: null,
} as const;

test("a stream test running past its saved end: its rounds stay loaded until it ends", () => {
  // live: the records come in the order netdiag.py writes them, analyzed every second
  const d = emptyRun(run);
  const live = new Tracker(d);
  let started = false, ended = false;
  for (let n = 0; n < N; n++) {
    if (!started && tOf(n) >= TEST_START) { addLog(d, streamStart); started = true; }
    addProbe(d, { t: tOf(n), rtt: rtt(n) });
    if (!ended && tOf(n) >= TEST_END + 0.3) { addLog(d, streamResult); ended = true; }
    if (n % 10 === 9) live.update(n + 1, true);
  }
  live.update(N, true);

  // one pass over the finished run
  const f = emptyRun(run);
  addLog(f, streamStart);
  addLog(f, streamResult);
  for (let n = 0; n < N; n++) addProbe(f, { t: tOf(n), rtt: rtt(n) });
  const whole = new Tracker(f);
  whole.update(N);

  expect(whole.lossT.filter((t) => t >= TEST_START && t < TEST_END + 0.3)).toEqual([]);
  expect(live.lossT.filter((t) => t >= GUESS && t < TEST_END + 0.3)).toEqual([]);
  expect(live.lossT).toEqual(whole.lossT);
});
