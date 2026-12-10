#!/usr/bin/env bash
# Analyse one binary and print where the report and graph landed.
# Usage: scripts/run.sh <binary> [model] [detail]
set -euo pipefail
cd "$(dirname "$0")/.."
bin="${1:?usage: scripts/run.sh <binary> [model] [detail]}"
model="${2:-qwen3:14b}"
detail="${3:-normal}"
uv run python -m revvy.cli run "$bin" --model "$model" --detail "$detail"
out="revvy-out/$(sha256sum "$bin" | cut -d' ' -f1)"
echo
for f in report.md callgraph.svg callgraph.mmd rewrite; do
    [[ -e "$out/$f" ]] && echo "  $out/$f"
done
