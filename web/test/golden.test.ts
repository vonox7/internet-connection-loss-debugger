// The saved runs: what this viewer reads must match what netdiag.py's report counted.
import { expect, test } from "bun:test";
import { existsSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { RunStore, isRunId } from "../server/store.ts";
import { rounds, targetCounts } from "../analysis/model.ts";

const LOGS = resolve(import.meta.dir, "../../netdiag-logs");
const runs = existsSync(LOGS)
  ? readdirSync(LOGS).filter((id) => isRunId(id) && existsSync(join(LOGS, id, "summary.json")))
  : [];
const store = new RunStore(LOGS);

test.skipIf(!runs.length)("saved runs: probes sent / lost / resent per target as in summary.json", async () => {
  for (const id of runs) {
    const r = (await store.get(id))!;
    const s = r.summary!;
    expect(rounds(r.data), id).toBe(s.rounds);
    const counts = targetCounts(r.data);
    r.data.targets.forEach((t, i) => {
      const want = s.targets.find((x) => x.name === t.name)!;
      expect([id, t.name, counts[i]!.sent, counts[i]!.lost, counts[i]!.resent])
        .toEqual([id, t.name, want.sent, want.lost, want.resent]);
    });
  }
}, 60_000);

test.skipIf(!runs.length)("requests that come in together read a run once", async () => {
  const id = runs[0]!;
  const fresh = new RunStore(LOGS);
  const all = await Promise.all(Array.from({ length: 5 }, () => fresh.get(id)));
  const want = new Set(all.map((r) => rounds(r!.data)));
  expect([...want]).toEqual([all[0]!.summary!.rounds]);
});
