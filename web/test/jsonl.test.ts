import { afterAll, expect, test } from "bun:test";
import { appendFileSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { JsonlTail } from "../server/store.ts";

const dir = mkdtempSync(join(tmpdir(), "netdiag-test-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

async function all(tail: JsonlTail, chunk?: number) {
  const out: unknown[] = [];
  await tail.read((r) => out.push(r), chunk);
  return out;
}

test("a line still being written is read once it's complete", async () => {
  const path = join(dir, "a.jsonl");
  writeFileSync(path, '{"n":0}\n{"n":1}\n{"n":2,"t"');
  const tail = new JsonlTail(path);
  expect(await all(tail)).toEqual([{ n: 0 }, { n: 1 }]);
  expect(await all(tail)).toEqual([]);
  appendFileSync(path, ':5}\n{"n":3}\n');
  expect(await all(tail)).toEqual([{ n: 2, t: 5 }, { n: 3 }]);
});

test("small chunks, lines longer than a chunk, and non-ASCII text across chunk edges", async () => {
  const path = join(dir, "b.jsonl");
  const recs = Array.from({ length: 50 }, (_, i) => ({ i, text: "hop2-isp·1400B ".repeat(i % 7) }));
  writeFileSync(path, recs.map((r) => JSON.stringify(r) + "\n").join(""));
  expect(await all(new JsonlTail(path), 7)).toEqual(recs);
});

test("a broken line in the middle (crash, then appended to) is skipped", async () => {
  const path = join(dir, "c.jsonl");
  writeFileSync(path, '{"n":0}\n{"n":1,"rt\n{"n":2}\n');
  expect(await all(new JsonlTail(path))).toEqual([{ n: 0 }, { n: 2 }]);
});
