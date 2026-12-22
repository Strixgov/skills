#!/usr/bin/env bash
# Run every plugin test suite in this repository.
#
# Exit 0 all suites passed (skips are allowed, and are printed)
#      1 a suite failed
#
# A suite that exits 3 means "a dependency this suite needs is not here" — the
# SIEM command tests need the private forwarder, for instance. That is reported
# as SKIP and does not fail the build, but it is never silent: a skipped suite
# is a suite that did not run, and the summary says so.
set -uo pipefail
cd "$(dirname "$0")/.."

pass=0; fail=0; skip=0
declare -a failed=() skipped=()

run() {
  local label="$1" dir="$2"; shift 2
  local out status
  out=$( cd "$dir" && "$@" 2>&1 ); status=$?
  local tail; tail=$(printf '%s\n' "$out" | tail -1)
  case $status in
    0) printf '  \033[32mPASS\033[0m  %-44s %s\n' "$label" "$tail"; pass=$((pass+1)) ;;
    3) printf '  \033[33mSKIP\033[0m  %-44s %s\n' "$label" "$tail"; skip=$((skip+1)); skipped+=("$label") ;;
    *) printf '  \033[31mFAIL\033[0m  %-44s exit=%d\n' "$label" "$status"
       printf '%s\n' "$out" | sed 's/^/        /'
       fail=$((fail+1)); failed+=("$label") ;;
  esac
}

echo "Strix plugin test suites"
echo "========================================================================"

run "proof-room / renderer"        plugins/strix-proof-room node tests/test_renderer.mjs
run "proof-room / artifact-scan"   plugins/strix-proof-room node tests/test_artifact_scan.mjs
run "proof-room / rules-parity"    plugins/strix-proof-room node tests/test_rules_parity.mjs
run "proof-room / govern"          plugins/strix-proof-room node tests/test_govern.mjs
run "proof-room / verdict-wording" plugins/strix-proof-room node tests/test_verdict_wording.mjs
run "personal / claim-lifecycle"   plugins/strix-personal   python3 tests/test_claim_lifecycle.py
run "personal / verdict-wording"   plugins/strix-personal   python3 tests/test_verdict_wording.py
run "personal / isolated-imports"  plugins/strix-personal   python3 tests/test_isolated_imports.py
run "personal / page-tamper"       plugins/strix-personal   python3 tests/test_page_tamper.py
run "personal / zero-coverage"     plugins/strix-personal   python3 tests/test_zero_findings_coverage.py
run "personal / browser-scripts"   plugins/strix-personal   python3 tests/test_browser_scripts.py
run "personal / page-control"      plugins/strix-personal   python3 tests/test_page_control.py
run "personal / page-approvals"    plugins/strix-personal   node tests/test_page_approvals.mjs
run "personal / relative-script"   plugins/strix-personal   python3 tests/test_relative_script.py
run "personal / apply-exit-codes"  plugins/strix-personal   python3 tests/test_apply_exit_codes.py
run "personal / document-stores"   plugins/strix-personal   python3 tests/test_document_store_flag.py
run "personal / downstream"        plugins/strix-personal   python3 tests/test_downstream_consumption.py
run "siem / preflight"             plugins/strix-siem       node tests/test_preflight.mjs
run "siem / commands"              plugins/strix-siem       node tests/test_commands.mjs
run "verifier / plugin-integration" plugins/strix-verifier  node tests/plugin-integration.test.mjs
run "verifier / vendor-provenance"  plugins/strix-verifier  node tests/vendor-provenance.test.mjs
run "release / version-agreement"   .                        node scripts/test_versions.mjs

echo "------------------------------------------------------------------------"
echo "Rule-table drift"
if ./scripts/sync-rules.sh --check >/dev/null 2>&1; then
  printf '  \033[32mPASS\033[0m  vendored rule table matches the canonical one\n'
  pass=$((pass+1))
else
  printf '  \033[31mFAIL\033[0m  vendored rule table has drifted — run scripts/sync-rules.sh\n'
  fail=$((fail+1)); failed+=("rule-table drift")
fi

echo "========================================================================"
printf '%d passed, %d failed, %d skipped\n' "$pass" "$fail" "$skip"
for s in "${skipped[@]:-}"; do [ -n "$s" ] && echo "  skipped: $s (a dependency was not available — it did NOT run)"; done
for f in "${failed[@]:-}";  do [ -n "$f" ] && echo "  failed:  $f"; done
[ "$fail" -eq 0 ] || exit 1
