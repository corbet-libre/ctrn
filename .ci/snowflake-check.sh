#!/usr/bin/env bash
# Run only on a CI worker with its provisioned native and browser tools.
set -euo pipefail
: "${CI_COMMIT_SHA:?}" "${CI_PIPELINE_NUMBER:?}" "${CARGO_HOME:?}"
awk -v minimum="${CI_MIN_AVAILABLE_MB:-8192}" '/MemAvailable:/ { if ($2 < minimum * 1024) exit 1 }' /proc/meminfo
cache="$CARGO_HOME/ctrn-snowflake"
mkdir -p "$cache"
exec 9>"$cache/check.lock"
flock -n 9 || { echo 'Another Snowflake check holds the cache'; exit 75; }
export RUNNER_TEMP="$PWD/.worker"
export GITHUB_ENV="$RUNNER_TEMP/browser.env"
export CARGO_TARGET_DIR="$cache/native-target"
export TORJS_TARGET_DIR="$cache/torjs-target"
export FERRY_TARGET_DIR="$cache/ferry-target"
export CARGO_BUILD_JOBS="${CI_JOBS:-2}" RUST_TEST_THREADS="${CI_JOBS:-2}"
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TERM_COLOR=never
export CARGO_NET_GIT_FETCH_WITH_CLI=true
export npm_config_cache="${npm_config_cache:-${CARGO_HOME%/cargo}/npm}"
export PUBLIC_BROWSER_EVIDENCE="$cache/evidence/$CI_COMMIT_SHA/$CI_PIPELINE_NUMBER"
mkdir -p "$RUNNER_TEMP" "$PUBLIC_BROWSER_EVIDENCE"
touch "$GITHUB_ENV"
evidence="$PUBLIC_BROWSER_EVIDENCE"
printf '%s\n' "$CI_COMMIT_SHA" > "$evidence/commit.txt"
{
  rustc --version
  cargo --version
  cargo clippy --version
  rustfmt --version
  wasm-ld --version
  pkg-config --modversion openssl sqlite3
  node --version
  chromium --version
} | tee "$evidence/toolchain.txt"
export BROWSER_BIN="$(command -v chromium)"
failed=0
run_check() {
  local name="$1" start rc
  shift
  start=$(date +%s)
  set +e
  "$@" 2>&1 | tee "$evidence/$name.log"
  rc=${PIPESTATUS[0]}
  set -e
  printf '%s\t%s\t%s\n' "$name" "$rc" "$(( $(date +%s) - start ))" | tee -a "$evidence/stages.tsv"
  if (( rc != 0 )); then failed=1; fi
  return "$rc"
}
# Consume the exact reviewed Ferry source without forwarding forge credentials.
# URL rewriting is scoped to this process and its children, never global Git config.
printf '%s  %s\n' "${FERRY_SOURCE_SHA256:?}" "${FERRY_SOURCE_BUNDLE:?}" | sha256sum --check
git clone --quiet --mirror "$FERRY_SOURCE_BUNDLE" "$RUNNER_TEMP/cfry-source.git"
git --git-dir="$RUNNER_TEMP/cfry-source.git" symbolic-ref HEAD refs/heads/main
revision=$(python3 -c 'import tomllib; print(next(p["source"].split("#", 1)[1] for p in tomllib.load(open("Cargo.lock", "rb"))["package"] if p["name"] == "cfry"))')
test "$(git --git-dir="$RUNNER_TEMP/cfry-source.git" rev-parse refs/heads/main)" = "$revision"
export GIT_CONFIG_COUNT=2
export GIT_CONFIG_KEY_0="url.file://$RUNNER_TEMP/cfry-source.git.insteadOf"
export GIT_CONFIG_VALUE_0=https://git.corbet.ch/corbet-libre/cfry.git
export GIT_CONFIG_KEY_1="$GIT_CONFIG_KEY_0"
export GIT_CONFIG_VALUE_1=https://git.corbet.ch/corbet-libre/cfry
printf '%s\n' "$revision" "$FERRY_SOURCE_SHA256" > "$evidence/cfry-source.txt"
# Validate and retain the accepted dependency snapshot without resolving again.
run_check resolve bash -c 'cargo metadata --locked --format-version 1 > "$RUNNER_TEMP/dependency-metadata.json"'
cp Cargo.lock "$evidence/Cargo.lock"
git clone --quiet https://git.corbet.ch/corbet-libre/cfry.git "$RUNNER_TEMP/ferry-resolve"
revision=$(python3 -c 'import tomllib; print(next(p["source"].split("#", 1)[1] for p in tomllib.load(open("Cargo.lock", "rb"))["package"] if p["name"] == "cfry"))')
git -C "$RUNNER_TEMP/ferry-resolve" checkout --quiet "$revision"
cp "$RUNNER_TEMP/ferry-resolve/Cargo.lock" cfry-Cargo.lock
cp cfry-Cargo.lock "$evidence/cfry-Cargo.lock"
sha256sum Cargo.lock cfry-Cargo.lock | tee "$evidence/locks.sha256"
python3 .github/check-first-party.py
checks=",${CHECKS:-native,wasm,public},"
if [[ "$checks" == *,native,* ]]; then
  run_check fmt cargo fmt --all --check || true
  run_check clippy cargo clippy --locked --all-targets --all-features -- -D warnings || true
  run_check test cargo test --locked --all-features || true
fi
if [[ "$checks" == *,wasm,* ]]; then
  export TOR_BROWSER_STAGE=service
  if run_check wasm bash .ci/browser-build.sh; then
    cp "$RUNNER_TEMP/tor-js/Cargo.lock" "$evidence/tor-js-Cargo.lock"
    cp "$RUNNER_TEMP/tor-js-lock.diff" "$evidence/tor-js-lock.diff"
    if [[ "$checks" == *,public,* ]]; then
      set -a
      source "$GITHUB_ENV"
      set +a
      openssl req -x509 -newkey rsa:2048 -nodes -keyout "$RUNNER_TEMP/https.key" -out "$RUNNER_TEMP/https.pem" -days 1 -subj '/CN=localhost' -addext 'subjectAltName=IP:127.0.0.1' 2>/dev/null
      export HTTPS_KEY="$RUNNER_TEMP/https.key" HTTPS_CERT="$RUNNER_TEMP/https.pem"
      run_check public python3 .ci/snowflake-browser.py || true
    fi
  fi
fi
echo "Snowflake evidence: $evidence"
cat "$evidence/stages.tsv"
exit "$failed"
