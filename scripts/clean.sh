#!/usr/bin/env bash
# Delete all analysis output (revvy-out*). Source and tests are untouched.
set -euo pipefail
cd "$(dirname "$0")/.."
rm -rf revvy-out revvy-out-*
echo "removed revvy-out*"
