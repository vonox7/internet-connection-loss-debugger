#!/bin/sh
# Golden data for test/analysis.test.ts: every saved run's input files copied to web/.golden/
# and analyzed there by the Python `report` (the run folders themselves stay untouched), in
# UTC like `bun test`.
# Holds the runs' IP addresses: .golden/ is in .gitignore, never commit it.
set -e
cd "$(dirname "$0")/.."
LOGS="${NETDIAG_LOGS:-../netdiag-logs}"
rm -rf .golden && mkdir .golden
for d in "$LOGS"/2*-*; do
  [ -f "$d/run.json" ] || continue
  id=$(basename "$d")
  mkdir ".golden/$id"
  cp "$d/run.json" "$d/probes.jsonl" ".golden/$id/"
  [ -f "$d/log.jsonl" ] && cp "$d/log.jsonl" ".golden/$id/"
  TZ=UTC python3 ../netdiag.py report ".golden/$id" > ".golden/$id/report.out" 2>&1 &
done
wait
ls .golden/*/summary.json | wc -l
