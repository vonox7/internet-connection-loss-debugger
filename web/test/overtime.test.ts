import { expect, test } from "bun:test";
import { lossByTime } from "../analysis/overtime.ts";
import { atTimer, scanViews, significance } from "../analysis/timers.ts";

// a loss at :10 and :40 of every minute for an hour, plus some random ones
const start = 1_800_000_000, end = start + 3600;
const timerT: number[] = [];
for (let t = start + 10; t < end; t += 30) timerT.push(t);
const randomT = [start + 123.4, start + 777.7, start + 1999.1, start + 3001.3];
const lossT = [...timerT, ...randomT].sort((a, b) => a - b);

test("finds a 30 s timer, for the whole run and the last minutes", () => {
  const views = scanViews(lossT, start, end, 0.05, 300, 5, []);
  expect(views.map((v) => v.label)).toEqual(["whole run", "last 5 min"]);
  const best = views[0]!.found[0]!;
  expect(best.period).toBe(30);
  expect(significance(best)).toBe(2);
  expect(views[0]!.losses).toBe(lossT.length);
  expect(timerT.every((t) => atTimer(best, t))).toBe(true);
  expect(randomT.some((t) => atTimer(best, t))).toBe(false);
});

test("loss per hour: the timer's part and the rest", () => {
  const best = scanViews(lossT, start, end, 0.05, null, 0, [])[0]!.found[0]!;
  const h = lossByTime(lossT.map((t) => [t, 0.5]), start, end, 0.05, [best], 3600, [], 0);
  // 1_800_000_000 is 08:00 UTC: one bucket, 72 000 rounds
  expect(h.length).toBe(1);
  expect(h[0]![1]).toBeCloseTo(72000);
  expect(h[0]![2]).toBeCloseTo(0.5 * lossT.length);
  expect(h[0]![3][0]).toBeCloseTo(0.5 * timerT.length);
});
