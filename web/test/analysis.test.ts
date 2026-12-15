// Golden tests: the TypeScript analysis against netdiag.py's `report`, on every saved run.
// The Python results come from test/make-golden.sh (web/.golden/, never committed: the runs
// hold IP addresses). Floats may differ in the last bits (sums, lgamma), nothing else may.
import { expect, test } from "bun:test";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { LoadedRun, isRunId } from "../server/store.ts";
import { analyze, eventJson } from "../analysis/summary.ts";
import { Tracker } from "../analysis/tracker.ts";
import { addProbe, emptyRun } from "../analysis/model.ts";
import type { RunJson, TargetJson } from "../schema/files.ts";

process.env.TZ = "UTC"; // as make-golden.sh ran the Python
const GOLDEN = resolve(import.meta.dir, "../.golden");
const runs = existsSync(GOLDEN)
  ? readdirSync(GOLDEN).filter((id) => isRunId(id) && existsSync(join(GOLDEN, id, "summary.json")))
  : [];

/** Paths where a and b differ (relative tolerance for floats). */
export function diff(a: unknown, b: unknown, path = "", out: string[] = [], tol = Number(process.env.TOL ?? 1e-6)): string[] {
  if (typeof a === "number" && typeof b === "number") {
    const ok = a === b || Math.abs(a - b) <= tol * Math.max(Math.abs(a), Math.abs(b), 1e-300);
    if (!ok) out.push(`${path}: ${a} != ${b}`);
  } else if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) out.push(`${path}: length ${a.length} != ${b.length}`);
    for (let i = 0; i < Math.min(a.length, b.length) && out.length < 30; i++) diff(a[i], b[i], `${path}[${i}]`, out, tol);
  } else if (a && b && typeof a === "object" && typeof b === "object") {
    const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
    for (const k of keys) diff((a as Record<string, unknown>)[k], (b as Record<string, unknown>)[k], `${path}.${k}`, out, tol);
  } else if (a !== b) out.push(`${path}: ${JSON.stringify(a)?.slice(0, 300)} != ${JSON.stringify(b)?.slice(0, 300)}`);
  return out;
}

for (const id of runs) {
  test(`${id}: summary.json and events.json as from netdiag.py`, async () => {
    const r = await LoadedRun.open(join(GOLDEN, id));
    await r.refresh();
    const a = analyze(r.data)!;
    const want = JSON.parse(readFileSync(join(GOLDEN, id, "summary.json"), "utf8"));
    const got = JSON.parse(JSON.stringify(a.summary));
    delete want.argv; delete got.argv;
    const d = diff(got, want);
    // comparisons are texts: show them whole
    expect(d.slice(0, 30)).toEqual([]);
    const ev = JSON.parse(readFileSync(join(GOLDEN, id, "events.json"), "utf8"));
    expect(diff(JSON.parse(JSON.stringify(a.events)), ev).slice(0, 20)).toEqual([]);
  }, 120_000);
}

test.skipIf(!runs.length)("a live run's pass, fed every second, finds what one pass over the whole run finds", async () => {
  const id = runs.find((x) => x === "20261213-174727") ?? runs[0]!;
  const r = await LoadedRun.open(join(GOLDEN, id));
  await r.refresh();
  const n = r.data.t.length;
  const whole = new Tracker(r.data);
  whole.update(n);
  const live = new Tracker(r.data);
  // 20 rounds (1 s at 50 ms) at a time
  for (let k = 20; k < n + 20; k += 20) live.update(Math.min(n, k), true);
  live.update(n);
  expect(live.events.map(eventJson)).toEqual(whole.events.map(eventJson));
  expect(live.lossT).toEqual(whole.lossT);
  expect([...live.rt]).toEqual([...whole.rt]);
  expect([...live.gaps]).toEqual([...whole.gaps]);
  expect(live.load.get("quiet")).toEqual(whole.load.get("quiet"));
}, 60_000);

test("speed: a 10 h run at 100 ms with 25 targets analyzes in under 2 s", () => {
  const targets: TargetJson[] = [
    { name: "home-router", addr: "192.168.1.1", rank: 0 },
    ...Array.from({ length: 6 }, (_, h) => ({ name: `hop${h + 2}`, addr: `10.0.${h}.1`, rank: 12 + h })),
    ...Array.from({ length: 18 }, (_, k) => ({
      name: `dest${k}`, addr: `203.0.113.${k % 6}`, rank: 100,
      ...(k % 3 === 1 ? { port: 443 } : k % 3 === 2 ? { udp: k % 2 ? 53 : 3478 } : {}),
    })),
  ];
  const run: RunJson = { version: 3, start: 1_765_600_000, interval: 0.1, link: "ethernet", link_label: "Ethernet", iface: "en0", setup: "router", targets };
  const d = emptyRun(run);
  const N = 360_000;
  let seed = 7;
  const rand = () => ((seed = (Math.imul(seed, 1103515245) + 12345) >>> 0) / 4294967296);
  for (let n = 0; n < N; n++) {
    addProbe(d, { t: run.start + n * 0.1, rtt: targets.map((t) => (rand() < 0.003 ? null : t.rank === 0 ? 1 + rand() : 8 + 4 * rand())) });
  }
  const t0 = performance.now();
  const a = analyze(d)!;
  const ms = performance.now() - t0;
  console.log(`10 h × 25 targets: ${ms.toFixed(0)} ms, ${a.events.length} events`);
  // the limit is for a Mac like the one it was written on; shared CI runners are slower and
  // vary (3.6 s on GitHub's macOS runner), so there the test only checks that it finishes
  if (!process.env.CI) expect(ms).toBeLessThan(2000);
}, 60_000);
