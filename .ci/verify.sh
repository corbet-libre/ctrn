#!/usr/bin/env bash
set -euo pipefail
# Merge stderr into stdout so failure messages stay in the kept log.
# Output routing only; commands and gates unchanged.
exec 2>&1
# Arti (fs-mistrust) refuses a state directory whose ancestors another user can
# replace. Run the Rust tests from a private 0700 root beneath HOME when every
# ancestor is owned by root or us and not group/world writable; otherwise keep
# the inherited TMPDIR and print why, so the test itself stays unweakened.
trusted_tmp="$HOME/.c$(id -u)"
if mkdir -p -m 0700 "$trusted_tmp" 2>/dev/null && python3 - "$trusted_tmp" <<'PY'
import os, stat, sys
uid = os.getuid()
path = os.path.realpath(sys.argv[1])
while True:
    info = os.lstat(path)
    if info.st_uid not in (0, uid) or info.st_mode & 0o022:
        sys.exit(1)
    parent = os.path.dirname(path)
    if parent == path:
        break
    path = parent
PY
then
  export TMPDIR="$trusted_tmp"
  echo "ctrn:tmpdir=$TMPDIR"
else
  echo "ctrn:tmpdir=inherited ${TMPDIR:-unset}; HOME=$HOME is not a trusted ancestor chain" >&2
  namei -l "$trusted_tmp" 2>/dev/null || true
fi
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export CARGO_PROFILE_DEV_DEBUG="${CARGO_PROFILE_DEV_DEBUG:-0}"
export CARGO_TERM_COLOR="${CARGO_TERM_COLOR:-always}"
export RUNNER_TEMP="${RUNNER_TEMP:-$(mktemp -d)}"
export GITHUB_PATH="${GITHUB_PATH:-$RUNNER_TEMP/github_path}"
export GITHUB_ENV="${GITHUB_ENV:-$RUNNER_TEMP/github_env}"
touch "$GITHUB_PATH" "$GITHUB_ENV"

# Lock hygiene: FD 8 (toolchain) and 9 (state) are owned by run-cached.sh.
# Close inherited copies so fixture daemons below can never retain the locks.
{ exec 8>&- 9>&-; } 2>/dev/null || true

# Job-owned daemon cleanup: kill any leftover fixture children on exit.
# FD 8/9 (toolchain/state locks) are owned by run-cached.sh, never touched here.
cleanup_job_daemons() {
  jobs -p | xargs -r kill 2>/dev/null || true
}
trap cleanup_job_daemons EXIT

rustc --version
cargo metadata --locked --format-version 1 > /dev/null
python3 .github/check-first-party.py
cargo fmt --all --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features
cargo check --locked --target wasm32-unknown-unknown --lib
(
  cargo metadata --locked --format-version 1 > dependency-metadata.json
  version=$(jq -r '.packages[] | select(.name == "wasm-bindgen") | .version' dependency-metadata.json)
  archive="wasm-bindgen-${version}-x86_64-unknown-linux-musl.tar.gz"
  base="https://github.com/wasm-bindgen/wasm-bindgen/releases/download/${version}"
  mkdir -p "$RUNNER_TEMP/wasm-runner"
  cd "$RUNNER_TEMP/wasm-runner"
  curl -A 'transport-ci/1.0' --fail --location --retry 3 --remote-name "$base/$archive"
  curl -A 'transport-ci/1.0' --fail --location --retry 3 --remote-name "$base/$archive.sha256sum"
  checksum=$(cut -d ' ' -f1 "$archive.sha256sum")
  printf '%s  %s\n' "$checksum" "$archive" | sha256sum --check
  tar -xzf "$archive" --strip-components=1
  echo "$PWD" >> "$GITHUB_PATH"
)
export PATH="$(tail -n 1 "$GITHUB_PATH"):$PATH"
export CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner
cargo test --locked --target wasm32-unknown-unknown --no-default-features --test contracts --test messages
# Nightly context: bare `cargo`/`rustc` on PATH are the real stable binaries
# (run-cached.sh prepends the stable toolchain dir), so `cargo +nightly`
# would fail. Resolve the actual nightly binaries explicitly (cshm precedent);
# the Tor legs below run in a scoped subshell with the proxy first.
rustup run nightly rustc --version
rustup run nightly cargo llvm-cov --version
# --- tor fixture (job-local Nix provisioning) ---
# tor-tools.sh builds tor 0.4.9.12 from the pinned dist.torproject.org tarball
# (sha256-checked) and chutney at 6cc1588. On Crow the pinned mkShell
# (.ci/check-shell.nix) already provides libevent/openssl/zlib headers and
# runtime libs, so configure links without host apt (tor-tools.sh takes the
# Crow branch via CI_TOR_LIB_OUT/DEV, set by run-cached.sh); outside Crow it
# keeps the original Ubuntu `sudo apt-get` fallback.
: "${CI_TOR_LIB_OUT:?Missing nix Tor library paths from run-cached.sh}"
: "${CI_TOR_LIB_DEV:?Missing nix Tor header paths from run-cached.sh}"
(
  export RUSTUP_TOOLCHAIN=nightly
  export PATH="$CARGO_HOME/bin:$PATH"
  export RUSTC="$(rustup which --toolchain nightly rustc)"
  export CARGO="$(rustup which --toolchain nightly cargo)"
  echo 'ctrn:stage=tor-tools'
  if bash .ci/tor-tools.sh; then
    echo 'ctrn:tor-tools=ok'
  else
    rc=$?
    echo "ctrn:tor-tools=failed rc=$rc" >&2
    exit "$rc"
  fi
  echo 'ctrn:stage=native-coverage'
  # Job-local coverage target (ctrn carries warm coverage; without scoping,
  # its target dir embeds this checkout path for the next job). Dedicated
  # standalone subshell under standard set -e (NOT an if condition, where
  # errexit would be suppressed); temp allocated by separate assignment with
  # fail-closed handling, verified outside the worktree, cleaned by this
  # caller. tor-tools.sh stays outside the coverage target. The child
  # native-coverage.sh keeps its own `trap report EXIT`, which necessarily
  # runs before this parent trap: the child process must exit (reports done)
  # before `bash` returns here.
  coverage_rc=0
  (
    coverage_target="$(mktemp -d "${RUNNER_TEMP:-/tmp}/ctrn-coverage-XXXXXX")" || exit 2
    test -n "$coverage_target" || exit 2
    case "$coverage_target" in "$PWD"/*) echo 'ctrn: coverage temp inside worktree, refusing' >&2; exit 2;; esac
    trap 'rm -rf -- "$coverage_target"' EXIT
    # Cargo refuses to clean a target directory without this tag file.
    printf 'Signature: 8a477f597d28d172789f06886806bc55\n# Created by ctrn CI\n' > "$coverage_target/CACHEDIR.TAG"
    export CARGO_TARGET_DIR="$coverage_target"
    bash .ci/native-coverage.sh
  ) || coverage_rc=$?
  if [ "$coverage_rc" -ne 0 ]; then
    echo "ctrn:native-coverage=failed rc=$coverage_rc" >&2
    exit "$coverage_rc"
  fi
  echo 'ctrn:native-coverage=ok'
)

cargo metadata --locked --format-version 1 > /dev/null
bash .ci/browser-build.sh
# The browser leg re-runs tor-tools.sh in CI (separate job, fresh env); it is
# idempotent (skips the Tor compile when cached) and preserved verbatim.
bash .ci/tor-tools.sh
# Exact GHA step-env emulation: browser-build.sh exports TORJS_DIST,
# TOR_GATEWAY_BIN and FERRY_BROWSER only via $GITHUB_ENV (subprocess env does
# not propagate, matching separate GHA steps). Load exactly those known keys;
# any other key fails closed. GITHUB_PATH lines prepend to PATH in order.
for _line in TORJS_DIST TOR_GATEWAY_BIN FERRY_BROWSER; do
  _val="$(grep -h "^${_line}=" "$GITHUB_ENV" 2>/dev/null | tail -n 1 | cut -d= -f2- || true)"
  if [ -z "${_val:-}" ]; then echo "Missing ${_line} in $GITHUB_ENV" >&2; exit 2; fi
  export "${_line}=${_val}"
done
if grep -v -E '^(TORJS_DIST|TOR_GATEWAY_BIN|FERRY_BROWSER)=' "$GITHUB_ENV" | grep -q '='; then
  echo "Unexpected keys in $GITHUB_ENV" >&2; exit 2
fi
while IFS= read -r _dir || [ -n "$_dir" ]; do
  [ -n "$_dir" ] && export PATH="$_dir:$PATH"
done < "$GITHUB_PATH"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$RUNNER_TEMP/https.key" -out "$RUNNER_TEMP/https.pem" -days 1 -subj '/CN=localhost' -addext 'subjectAltName=IP:127.0.0.1' 2>/dev/null
export HTTPS_KEY="$RUNNER_TEMP/https.key" HTTPS_CERT="$RUNNER_TEMP/https.pem"
export BROWSER_BIN="$(command -v google-chrome)"
export CHUTNEY_SOURCE="$HOME/.cache/ctrn-tools/chutney"
export TOR_BIN="$HOME/.cache/ctrn-tools/bin/tor"
export TOR_GENCERT_BIN="$HOME/.cache/ctrn-tools/bin/tor-gencert"
export TOR_BROWSER_DRIVER="$PWD/.ci/browser-driver.mjs"
export TOR_ARTIFACT="$RUNNER_TEMP/browser-evidence"
"$HOME/.cache/ctrn-tools/venv/bin/python" .ci/private-network.py

python3 .github/test-source-coverage.py && python3 .github/check-source-coverage.py coverage.lcov coverage.json coverage.txt
