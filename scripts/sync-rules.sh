#!/usr/bin/env bash
# Keep strix-personal's vendored copy of the artifact-claim rule table in step
# with the canonical one in strix-proof-room.
#
# The two scanners (Node and Python) must agree on what "unsound" means. The
# parity test DETECTS drift; this is what repairs it, so nobody has to remember
# the right cp invocation.
#
#   sync-rules.sh           copy canonical -> vendored
#   sync-rules.sh --check   exit 1 if they differ, change nothing
set -euo pipefail
cd "$(dirname "$0")/.."

CANON="plugins/strix-proof-room/rules/artifact-claim-rules.json"
VENDORED="plugins/strix-personal/scripts/_artifact/artifact-claim-rules.json"

for f in "$CANON" "$VENDORED"; do
  [ -f "$f" ] || { echo "sync-rules: missing $f" >&2; exit 2; }
done

if [ "${1:-}" = "--check" ]; then
  if cmp -s "$CANON" "$VENDORED"; then
    echo "sync-rules: in step"
    exit 0
  fi
  echo "sync-rules: DRIFTED" >&2
  diff -u "$VENDORED" "$CANON" | head -40 >&2 || true
  echo "sync-rules: run scripts/sync-rules.sh to repair" >&2
  exit 1
fi

# The canonical copy is the only source. Never sync the other way: an edit made
# in the vendored copy is an edit made in the wrong place.
cp "$CANON" "$VENDORED"
echo "sync-rules: $VENDORED <- $CANON"
