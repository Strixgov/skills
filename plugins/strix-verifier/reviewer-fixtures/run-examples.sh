#!/usr/bin/env bash
# Reproduce the offline and tamper examples. No network, account or credentials.
set -u
cd "$(dirname "$0")"
V=../vendor/strixgov-verifier/bin/verify.mjs
node "$V" receipt offline/receipt.json  --jwks offline/jwks.json  --json >/tmp/o.json;  o=$?
node "$V" receipt tampered/receipt.json --jwks tampered/jwks.json --json >/tmp/t.json; t=$?
echo "offline  exit=$o (expect 0) $(grep -o '"verificationStatus": "[A-Z_]*"' /tmp/o.json)"
echo "tampered exit=$t (expect 1) $(grep -o '"verificationStatus": "[A-Z_]*"' /tmp/t.json)"
[ "$o" = 0 ] && [ "$t" = 1 ] && echo "PASS" || { echo "FAIL"; exit 1; }
