#!/usr/bin/env bash
# Run the unit tests. Extra args go to unittest (e.g. -k verify).
set -euo pipefail
cd "$(dirname "$0")/.."
exec uv run python -m unittest discover -s tests "$@"
