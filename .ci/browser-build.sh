#!/usr/bin/env bash
# CI worker only: build the reviewed TorJS/Arti fork and both neutral Wasm ports.
set -euo pipefail
if [[ "${1:-}" == service-artifact ]]; then
  shift
  exec bash "$(dirname "$0")/v01-browser-service.sh" "$@"
fi
: "${RUNNER_TEMP:?CI worker required}"
# Preserve fixture URLs with generated output; esbuild must be provisioned.
esbuild browser/tor-streams.ts --format=esm --target=es2022 --outfile=browser/tor-streams.mjs
port_target="${CARGO_TARGET_DIR:-$PWD/target}"
export CARGO_TARGET_DIR="${TORJS_TARGET_DIR:-$RUNNER_TEMP/torjs-target}"
torjs="$RUNNER_TEMP/tor-js"
arti="$RUNNER_TEMP/arti"
git clone --quiet "${TORJS_GIT_URL:-https://github.com/privacy-ethereum/tor-js.git}" "$torjs"
git -C "$torjs" checkout --quiet 65bb21d536a405ba706689ca384fad2ee25e60a7
git clone --quiet "${ARTI_GIT_URL:-https://github.com/voltrevo/arti.git}" "$arti"
git -C "$arti" checkout --quiet 2be5b51e895a687d1e7fc3ce1c01896730bcb9d3
browser_stage="${TOR_BROWSER_STAGE:-test-network}"
case "$browser_stage" in
  test-network) browser_features=(--features browser-test-network) ;;
  service) browser_features=() ;;
  *) echo "Unsupported browser source stage" >&2; exit 1 ;;
esac
python3 browser/upstream/apply.py "$torjs" "$arti" "$browser_stage"
cp browser/upstream/locks/tor-js-Cargo.lock "$torjs/Cargo.lock"
cp browser/upstream/locks/arti-Cargo.lock "$arti/Cargo.lock"
# The service stage's bridge support adds dependency edges between local Arti
# crates. Admit exactly those (no registry changes), record the difference,
# then build locked.
cargo metadata --format-version 1 --manifest-path "$torjs/Cargo.toml" > /dev/null
diff -u browser/upstream/locks/tor-js-Cargo.lock "$torjs/Cargo.lock" > "$RUNNER_TEMP/tor-js-lock.diff" || true
if grep -q '^[-+]source = ' "$RUNNER_TEMP/tor-js-lock.diff"; then
  echo "TorJS lock adjustment changed registry sources" >&2; exit 1
fi
cargo build --locked --manifest-path "$torjs/Cargo.toml" -p tor-js "${browser_features[@]}" --target wasm32-unknown-unknown
bash .ci/wasm-tools.sh 0.2.122 "$RUNNER_TEMP/tor-bindgen"
"$RUNNER_TEMP/tor-bindgen/wasm-bindgen" --target web --out-dir "$torjs/crates/tor-js-wasm/pkg" --out-name tor_js "$CARGO_TARGET_DIR/wasm32-unknown-unknown/debug/tor_js.wasm"
cargo build --locked --manifest-path "$torjs/Cargo.toml" -p tor-js-gateway
cargo test --locked --manifest-path "$torjs/Cargo.toml" -p tor-js-gateway tunnel::tests::
cargo test --locked --manifest-path "$torjs/Cargo.toml" -p tor-js-gateway config::tests::
(
  cd "$torjs"
  npm ci --ignore-scripts --no-audit --no-fund
  node --test test/unit/kpsGateway.test.mjs
  python3 - <<'PY'
from pathlib import Path
source = Path('build.mjs').read_text()
needle = '    verifyGzipSizes,\n'
assert source.count(needle) == 1
Path('build.ctrn-fixture.mjs').write_text(source.replace(needle, ''))
PY
  npm_config_offline=true node build.ctrn-fixture.mjs
)
echo "TORJS_DIST=$torjs/dist" >> "$GITHUB_ENV"
echo "TOR_GATEWAY_BIN=$CARGO_TARGET_DIR/debug/tor-js-gateway" >> "$GITHUB_ENV"
export CARGO_TARGET_DIR="$port_target"
cargo build --locked --target wasm32-unknown-unknown --lib
cargo metadata --locked --format-version 1 > "$RUNNER_TEMP/ctrn-metadata.json"
version=$(jq -r '.packages[] | select(.name == "wasm-bindgen") | .version' "$RUNNER_TEMP/ctrn-metadata.json")
bash .ci/wasm-tools.sh "$version" "$RUNNER_TEMP/port-bindgen"
"$RUNNER_TEMP/port-bindgen/wasm-bindgen" --target web --out-dir browser/pkg --out-name ctrn "$CARGO_TARGET_DIR/wasm32-unknown-unknown/debug/ctrn.wasm"
ferry="$RUNNER_TEMP/cfry"
git clone --quiet https://git.corbet.ch/corbet-libre/cfry.git "$ferry"
revision=$(python3 -c 'import tomllib; print(next(p["source"].split("#", 1)[1] for p in tomllib.load(open("Cargo.lock", "rb"))["package"] if p["name"] == "cfry"))')
git -C "$ferry" checkout --quiet "$revision"
# Both ports use the same CI-resolved dependency closure.
cp cfry-Cargo.lock "$ferry/Cargo.lock"
export CARGO_TARGET_DIR="${FERRY_TARGET_DIR:-$ferry/target}"
cargo build --locked --manifest-path "$ferry/Cargo.toml" --target wasm32-unknown-unknown --lib
cargo metadata --locked --manifest-path "$ferry/Cargo.toml" --format-version 1 > "$RUNNER_TEMP/cfry-metadata.json"
version=$(jq -r '.packages[] | select(.name == "wasm-bindgen") | .version' "$RUNNER_TEMP/cfry-metadata.json")
bash .ci/wasm-tools.sh "$version" "$RUNNER_TEMP/ferry-bindgen"
"$RUNNER_TEMP/ferry-bindgen/wasm-bindgen" --target web --out-dir "$ferry/browser/pkg" --out-name cfry "$CARGO_TARGET_DIR/wasm32-unknown-unknown/debug/cfry.wasm"
echo "FERRY_BROWSER=$ferry/browser" >> "$GITHUB_ENV"
