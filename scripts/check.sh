#!/usr/bin/env bash
# Pre-commit check: byte-compile everything, run tests, then revvy doctor.
set -euo pipefail
cd "$(dirname "$0")/.."
echo "== compile"
uv run python -m compileall -q revvy tests
echo "== tests"
uv run python -m unittest discover -s tests
echo "== doctor"
uv run python -m revvy.cli doctor
