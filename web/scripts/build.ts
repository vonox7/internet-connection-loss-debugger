// One self-contained executable: the server, the analysis worker and the built frontend,
// with Bun inside (nobody needs Bun to run it).
//   bun run build            dist/netdiag-web, for this Mac
//   bun run build:release    dist/netdiag-web-darwin-arm64 and -x64, for a GitHub release
// netdiag.py looks for netdiag-web next to itself or on the PATH (run --web, web).

import { $ } from "bun";
import { resolve } from "node:path";

const root = resolve(import.meta.dir, "..");
const release = process.argv.includes("--release");
const targets = release ? ["bun-darwin-arm64", "bun-darwin-x64"] : [null];

for (const target of targets) {
  const out = resolve(root, "dist", target ? `netdiag-web-${target.replace("bun-", "")}` : "netdiag-web");
  const t = target ? [`--target=${target}`] : [];
  // NODE_ENV fixed at build time: no hot reload, the frontend served as built
  await $`bun build --compile --minify ${t} --define process.env.NODE_ENV='"production"' server/index.ts server/analysis-worker.ts --outfile ${out}`.cwd(root);
  console.log(`built ${out}`);
}
