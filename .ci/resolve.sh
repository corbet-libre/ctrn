#!/usr/bin/env bash
set -euo pipefail
: "${RUNNER_TEMP:?CI worker required}"
cargo update
revision=$(python3 -c 'import tomllib; print(next(p["source"].split("#", 1)[1] for p in tomllib.load(open("Cargo.lock", "rb"))["package"] if p["name"] == "cfry"))')
ferry="$RUNNER_TEMP/ferry-resolve"
git clone --quiet https://git.corbet.ch/corbet-libre/cfry.git "$ferry"
git -C "$ferry" checkout --quiet "$revision"
cargo update --manifest-path "$ferry/Cargo.toml"
cp "$ferry/Cargo.lock" cfry-Cargo.lock
rustc --version > resolver.txt
cargo --version >> resolver.txt
date -u +%FT%TZ >> resolver.txt
sha256sum Cargo.lock cfry-Cargo.lock >> resolver.txt
