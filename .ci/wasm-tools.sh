#!/usr/bin/env bash
set -euo pipefail
version="$1"
destination="$2"
archive="wasm-bindgen-${version}-x86_64-unknown-linux-musl.tar.gz"
base="${WASM_BINDGEN_DOWNLOAD_BASE:-https://github.com/wasm-bindgen/wasm-bindgen/releases/download}/${version}"
mkdir -p "$destination"
cd "$destination"
curl -A 'transport-ci/1.0' --fail --location --retry 3 --remote-name "$base/$archive"
curl -A 'transport-ci/1.0' --fail --location --retry 3 --remote-name "$base/$archive.sha256sum"
checksum=$(cut -d ' ' -f1 "$archive.sha256sum")
printf '%s  %s\n' "$checksum" "$archive" | sha256sum --check
tar -xzf "$archive" --strip-components=1
