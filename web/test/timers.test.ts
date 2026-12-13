// The timer detector on synthetic runs (the validation in AGENT-CONTEXT.md): random loss
// must not look like a timer, and real timers must be found at their period and moment,
// not at a divisor (30 s showing as 6 s) and without their multiples showing up as well.
import { expect, test } from "bun:test";
import { scanTimers, significance } from "../analysis/timers.ts";

/** a seeded random number generator (xoshiro128**, seeded by splitmix32): the same runs
 *  every time. (mulberry32 made a run with a real 297 s pattern in it, which got flagged.) */
function rng(seed: number) {
  const sm = () => {
    seed = (seed + 0x9e3779b9) | 0;
    let z = seed;
    z = Math.imul(z ^ (z >>> 16), 0x85ebca6b);
    z = Math.imul(z ^ (z >>> 13), 0xc2b2ae35);
    return (z ^ (z >>> 16)) >>> 0;
  };
  let a = sm(), b = sm(), c = sm(), d = sm();
  return () => {
    const r = Math.imul(((Math.imul(b, 5) << 7) | (Math.imul(b, 5) >>> 25)), 9) >>> 0;
    const t = b << 9;
    c ^= a; d ^= b; b ^= c; a ^= d; c ^= t;
    d = (d << 11) | (d >>> 21);
    return r / 4294967296;
  };
}

const START = 1_765_600_000; // a whole minute
const IV = 0.05;
/** probes go out on a fixed grid: a loss can only fall on a probe moment */
const onGrid = (t: number) => START + Math.round((t - START) / IV) * IV;

/** loss rounds of a run of `dur` s: random outages (1-3 rounds) at `perMin` per minute */
function randomLoss(r: () => number, dur: number, perMin: number): number[] {
  const out: number[] = [];
  let t = START;
  for (;;) {
    t += -Math.log(1 - r()) * 60 / perMin;
    if (t >= START + dur) break;
    const len = 1 + Math.floor(r() * 3);
    for (let k = 0; k < len; k++) out.push(onGrid(t) + k * IV);
  }
  return out;
}

const found = (times: number[], dur: number) =>
  scanTimers([...times].sort((a, b) => a - b), START, START + dur, IV, []).timers.filter((c) => significance(c) === 2);

test("600 runs of random loss: no timer", () => {
  const r = rng(1);
  let flagged = 0;
  for (let i = 0; i < 600; i++) {
    const dur = 600 + r() * 4 * 3600;
    const loss = randomLoss(r, dur, 0.5 + r() * 20);
    if (found(loss, dur).length) flagged++;
  }
  expect(flagged).toBe(0);
}, 120_000);

for (const P of [2, 6, 7, 10, 12, 30]) {
  test(`a ${P} s timer is found at its moment, and only it`, () => {
    const r = rng(P);
    const dur = 2 * 3600, phase = 0.37 * P;
    const loss = randomLoss(r, dur, 3);
    for (let c = START + phase; c < START + dur; c += P) {
      // the timer hits most cycles, a few ms early or late
      if (r() < 0.6) loss.push(onGrid(c + (r() - 0.5) * 0.08));
    }
    const timers = found(loss, dur);
    expect(timers.map((c) => c.period)).toEqual([P]);
    const off = Math.abs(((timers[0]!.phase - (START + phase)) % P + P * 1.5) % P - P / 2);
    expect(off).toBeLessThan(0.1);
  }, 60_000);
}
