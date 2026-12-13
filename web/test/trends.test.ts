// The Trends against netdiag.py: the trend tables in the golden report.txt (made by
// test/make-golden.sh, in UTC) must come out the same, line by line.
import { expect, test } from "bun:test";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { LoadedRun, isRunId } from "../server/store.ts";
import { Tracker } from "../analysis/tracker.ts";
import { rounds } from "../analysis/model.ts";
import { type TrendChart, trendCharts, trends } from "../analysis/trends.ts";
import { fixed } from "../analysis/py.ts";

process.env.TZ = "UTC";
const GOLDEN = resolve(import.meta.dir, "../.golden");
const runs = existsSync(GOLDEN) ? readdirSync(GOLDEN).filter((id) => isRunId(id) && existsSync(join(GOLDEN, id, "report.txt"))) : [];

/** the table lines of trend_lines() in netdiag.py (no colors, 120 columns) */
function tableLines(c: TrendChart): string[] {
  const fmt = (v: number | null) => v === null ? "-" : c.unit === "%" ? fixed(v, 2) : c.unit === "ms" ? fixed(v, 1) : fixed(v, 0);
  const lw = Math.min(Math.max(...c.series.map((s) => s.label.length)) + 2, Math.max(12, 119 - 54));
  const head = c.title + (c.unit ? ` · ${c.unit}` : "") + ` · range: the middle 80 % of the ${c.k}-min values`;
  return [head, ...c.series.map((s) => {
    const rng = s.lo !== null ? `${fmt(s.lo)} – ${fmt(s.hi)}` : "-";
    return "   " + s.label.slice(0, lw).padEnd(lw) + fmt(s.mean).padStart(8) + rng.padStart(18) + fmt(s.start).padStart(9) + fmt(s.end).padStart(8);
  })];
}

for (const id of runs) {
  test(`${id}: trend tables as in report.txt`, async () => {
    const r = await LoadedRun.open(join(GOLDEN, id));
    await r.refresh();
    const tr = new Tracker(r.data);
    tr.update(rounds(r.data));
    const report = readFileSync(join(GOLDEN, id, "report.txt"), "utf8").split("\n").map((l) => l.trimEnd());
    const lines = trendCharts(trends(r.data, tr), 0).flatMap(tableLines);
    expect(lines.length).toBeGreaterThan(5);
    console.log(id, lines.length, "lines, e.g.", JSON.stringify(lines[2]));
    const missing = lines.filter((l) => !report.includes(l.trimEnd()));
    expect(missing).toEqual([]);
  }, 60_000);
}
