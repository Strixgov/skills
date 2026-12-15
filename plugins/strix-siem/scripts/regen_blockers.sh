#!/usr/bin/env bash
# Regenerate docs/REMAINING-BLOCKERS.md from the forwarder's own gates file.
set -e
FWD="${1:-$(node "$(dirname "$0")/siem_preflight.mjs" --print-dir)}"
node "$(dirname "$0")/gen_blockers.cjs" "$FWD" > "$(dirname "$0")/../docs/REMAINING-BLOCKERS.md"
echo "regenerated from $FWD"
