#!/usr/bin/env bash
# Execute the manifest's selected checks with content-keyed result reuse.
# ctrn has no cargo-deny surface in CI (dependency-policy is first-party only),
# so there is no advisories check; CHECKS is the manifest job selection
# ('verify', or a milestone Tor job executed fresh, never from result cache).
set -euo pipefail
# Merge stderr into stdout so failure messages stay in the kept log.
# Output routing only; commands and gates unchanged.
exec 2>&1
: "${CCID_BIN:?Missing verified ccid job runtime}"
: "${CI_COMMIT_SHA:?Missing verified source revision}"
: "${CI_REPOSITORY_URL:?Missing canonical repository identity}"
: "${CHECKS:?Missing declared check selection}"
case "$CHECKS" in
  verify|private-network|snowflake-browser) ;;
  *) echo "CHECKS must be a declared manifest selection, got: $CHECKS" >&2; exit 2 ;;
esac
# Mark bootstrap milestones on stdout so an early exit 1 without output
# still pinpoints the section (prior run died here, exact guard unknown
# from that evidence). Same guards, only added markers.
echo 'stage: bootstrap env guards ok'
test -f Cargo.lock || { echo 'Cargo.lock must be present (committed snapshot)' >&2; exit 2; }
test -f cfry-Cargo.lock || { echo 'cfry-Cargo.lock must be present (committed snapshot)' >&2; exit 2; }
cache_root=${CI_CACHE_ROOT:-${CARGO_HOME:-}}
[[ $cache_root = /* ]] || { echo 'An absolute persistent CI_CACHE_ROOT or CARGO_HOME is required' >&2; exit 2; }
namespace=$(printf '%s' "$CI_REPOSITORY_URL" | sha256sum | cut -c1-24)
state="$cache_root/ccid-cached/$namespace"
toolchains=${CI_TOOLCHAIN_ROOT:-$cache_root/ccid-cached/toolchains}
[[ $toolchains = /* ]] || { echo 'CI_TOOLCHAIN_ROOT must be absolute' >&2; exit 2; }
mkdir -p "$state" "$toolchains"
exec 9>"$state/lock"
flock -w "${CI_TIMEOUT:-2700}" 9
mkdir -p "$state/moon-cache/hashes" "$state/moon-cache/outputs" "$state/moon-home"
mkdir -p .moon/cache
ln -s "$state/moon-cache/hashes" .moon/cache/hashes
ln -s "$state/moon-cache/outputs" .moon/cache/outputs
echo 'stage: bootstrap dirs+lock+moon ok'
# Tool installation is an explicit part of this job, in persistent CI storage.
# jq reads the lock-matched wasm-bindgen version; curl fetches the matching
# wasm runner; node runs the browser gateway unit tests and fixture build;
# openssl mints the job-local HTTPS identity for the browser Tor leg.
# chromium stands in for CI's google-chrome via a compat shim (see below).
# Static shim validation: CI calls are `command -v google-chrome` (PATH
# resolution), `google-chrome --version` (fingerprint; chromium supports the
# flag with identical output shape), and BROWSER_BIN launch via Node
# playwright with standard headless/remote-debugging flags (chromium accepts
# the same flags; full browser contract still needs a Crow run — heavy).
# Tor fixture build inputs: tor-tools.sh compiles tor 0.4.9.12 from the pinned
# tarball on cache miss, needing -dev headers. Export store path lists only;
# verify.sh scopes LD_LIBRARY_PATH/PKG_CONFIG_PATH/CC to the Tor legs so
# stable gates keep the proto toolchain environment.
tool_source=github:NixOS/nixpkgs/b7c2ada94fe99c15b0dbcf4d11fd7850b957a436?narHash=sha256-IItrdb7Puk05RqOBWZYFC5X6Wl1sJmCfh5MWVHw5iMM=
tool_paths=$(nix build --no-link --print-out-paths "$tool_source#moon" "$tool_source#proto" "$tool_source#jq" "$tool_source#curl" "$tool_source#nodejs_22" "$tool_source#python3" "$tool_source#openssl" "$tool_source#chromium" "$tool_source#cargo-llvm-cov" "$tool_source#git" "$tool_source#gcc" "$tool_source#gnumake" "$tool_source#pkg-config" "$tool_source#libevent" "$tool_source#zlib")
for path in $tool_paths; do PATH="$path/bin:$PATH"; done
export CI_TOR_LIB_OUT="$(nix build --no-link --print-out-paths "$tool_source#libevent^out" "$tool_source#openssl^out" "$tool_source#zlib^out")"
export CI_TOR_LIB_DEV="$(nix build --no-link --print-out-paths "$tool_source#libevent^dev" "$tool_source#openssl^dev" "$tool_source#zlib^dev")"
export PROTO_HOME="$toolchains/proto" RUSTUP_HOME="$toolchains/rustup"
shared_cargo_home=${CARGO_HOME:-}
export CARGO_HOME="$toolchains/cargo" MOON_HOME="$state/moon-home"
export PROTO_AUTO_CLEAN=false PROTO_TELEMETRY=false PROTO_YES=true
export RUSTUP_INIT_SKIP_PATH_CHECK=yes RUSTUP_TOOLCHAIN=stable
export PATH="$(dirname "$CCID_BIN"):$CARGO_HOME/bin:$PROTO_HOME/shims:$PROTO_HOME/bin:$PATH"
export CI_JOBS="${CI_JOBS:-2}" CARGO_BUILD_JOBS="${CI_JOBS:-2}"
export RUST_TEST_THREADS="${CI_TEST_THREADS:-2}"
export CARGO_NET_GIT_FETCH_WITH_CLI=true
# Append to any git config the verified runtime already supplies through the environment.
git_config_base=${GIT_CONFIG_COUNT:-0}
export GIT_CONFIG_COUNT=$((git_config_base + 2))
export "GIT_CONFIG_KEY_$((git_config_base + 0))=url.https://git.corbet.ch/corbet-libs/.insteadOf"
export "GIT_CONFIG_VALUE_$((git_config_base + 0))=https://github.com/corbet-libs/"
export "GIT_CONFIG_KEY_$((git_config_base + 1))=url.https://git.corbet.ch/corbet-foss/.insteadOf"
export "GIT_CONFIG_VALUE_$((git_config_base + 1))=https://github.com/corbet-foss/"
# Mirror the CI actions/cache entry for the fixture-owned Tor tool cache in
# persistent job state (best effort; a miss only rebuilds ephemerally).
# HOME-owned, no host mutation; freed on job exit with the state dir.
if [ -n "${HOME:-}" ]; then
  mkdir -p "$state/ctrn-tools" "$HOME/.cache"
  if [ ! -e "$HOME/.cache/ctrn-tools" ]; then ln -s "$state/ctrn-tools" "$HOME/.cache/ctrn-tools"; fi
fi
# Shared-first toolchain lock: jobs share a provisioned toolchain and take
# exclusive only to provision missing pieces. Same lock file, so old
# whole-job-exclusive runners interoperate (they just serialize).
TOOLCHAIN_LOCK_FILE="$toolchains/install.lock"
TOOLCHAIN_LOCK_TIMEOUT="${CI_TIMEOUT:-2700}"
TOOLCHAIN_WANT_NIGHTLY=1
TOOLCHAIN_WASM_TARGETS="stable:wasm32-unknown-unknown"
# shellcheck source=toolchain-lock.sh
source "$(dirname "${BASH_SOURCE[0]}")/toolchain-lock.sh"
toolchain_ensure
cargo_bin=$("$CARGO_HOME/bin/rustup" which --toolchain stable cargo)
test -x "$cargo_bin"
export PATH="$(dirname "$cargo_bin"):$PATH"
# CI resolves google-chrome from PATH; provide the pinned chromium behind that
# name so the browser leg keeps its exact gate command.
mkdir -p "${RUNNER_TEMP:?}/chrome-shim"
printf '#!/bin/sh\nexec chromium "$@"\n' > "$RUNNER_TEMP/chrome-shim/google-chrome"
chmod +x "$RUNNER_TEMP/chrome-shim/google-chrome"
export PATH="$RUNNER_TEMP/chrome-shim:$PATH"
export CCID_SOURCE_REVISION="$CI_COMMIT_SHA"
"$CCID_BIN" render --repo "$PWD" --check
proto --version
moon --version
rustc -vV
cargo --version
jq --version
curl --version
node --version
python3 --version
openssl version
google-chrome --version
git --version
gcc --version
pkg-config --version
rustup run nightly rustc -vV
rustup run nightly cargo llvm-cov --version
# The Tor configure probe (AC_CHECK_LIB) needs headers AND the linker path,
# which LD_LIBRARY_PATH/PKG_CONFIG_PATH alone cannot satisfy. Execute the
# check inside the pinned mkShell (.ci/check-shell.nix, same cmsh e16612f
# pattern) so configure links libevent/openssl/zlib. Re-prepend the verified
# ccid directory inside the shell so `ccid` on PATH stays exact.
# nix-shell resolves its --run shell via <nixpkgs>.bashInteractive from ambient
# NIX_PATH, which deterministic workers lack; pin it explicitly from the same
# tool closure so the shell is deterministic (check-shell inputs, tool pin,
# workflows and gates unchanged).
NIX_BUILD_SHELL=""
for out in $(nix build --no-link --print-out-paths "$tool_source#bashInteractive"); do
  if [ -x "$out/bin/bash" ]; then NIX_BUILD_SHELL="$out/bin/bash"; fi
done
test -n "$NIX_BUILD_SHELL" || { echo 'pinned bashInteractive provides no bin/bash' >&2; exit 2; }
export NIX_BUILD_SHELL
if [ "$CHECKS" = "verify" ]; then
  nix-shell .ci/check-shell.nix --run 'export PATH="$(dirname "$CCID_BIN"):$PATH"; set -e; "$CCID_BIN" cached --repo "$PWD" --check verify; test -s ".ccid/results/verify.jsonl"'
else
  # Milestone Tor jobs execute fresh on every dispatch: live-network evidence
  # must never be restored from a result cache. Warm compile caches still apply
  # through the shared target lock; the exit status is the result.
  nix-shell .ci/check-shell.nix --run 'export PATH="$(dirname "$CCID_BIN"):$PATH"; set -e; "$CCID_BIN" check --repo "$PWD" --check "$CHECKS"'
fi
