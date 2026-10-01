#!/usr/bin/env bash
set -euo pipefail
: "${RUNNER_TEMP:?CI worker required}"
# Instrument the real Arti adapter and the private Tor probe in the same profile
# set as the unit/lifecycle tests. The probe runs only once in this workflow.
source <(cargo +nightly llvm-cov show-env --sh --branch --no-cfg-coverage --no-cfg-coverage-nightly)
cargo +nightly llvm-cov clean --workspace
report() {
  local report_status=0
  cargo +nightly llvm-cov report --branch --ignore-filename-regex '/tests/' --json --output-path coverage.json || report_status=1
  # LLVM 23 crashes while exporting an empty per-function region list from Arti.
  # Only FN/FNDA diagnostics are omitted; DA/BRDA and summaries remain unchanged.
  LLVM_COV_FLAGS='-skip-functions' cargo +nightly llvm-cov report --branch --ignore-filename-regex '/tests/' --lcov --output-path coverage.lcov || report_status=1
  cargo +nightly llvm-cov report --branch --ignore-filename-regex '/tests/' --text --output-path coverage.txt || report_status=1
  return "$report_status"
}
trap report EXIT
cargo +nightly test --locked --all-features
cargo +nightly build --locked --example private_network
cargo +nightly metadata --locked --no-deps --format-version 1 > coverage-metadata.json
coverage_target=$(python3 -c 'import json; print(json.load(open("coverage-metadata.json"))["target_directory"])')
export CHUTNEY_SOURCE="$HOME/.cache/ctrn-tools/chutney"
export TOR_BIN="$HOME/.cache/ctrn-tools/bin/tor"
export TOR_GENCERT_BIN="$HOME/.cache/ctrn-tools/bin/tor-gencert"
export TOR_PROBE_BIN="$coverage_target/debug/examples/private_network"
export TOR_ARTIFACT="$RUNNER_TEMP/tor-evidence"
"$HOME/.cache/ctrn-tools/venv/bin/python" .ci/private-network.py
