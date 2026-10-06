#!/usr/bin/env bash
# Original production service stage only; no port graph, gateway or tool install.
set -euo pipefail
: "${CI:?CI worker required}" "${TORJS_SOURCE:?provision isolated pinned TorJS checkout with original npm dependencies}"
: "${ARTI_SOURCE:?provision isolated pinned Arti checkout}" "${TORJS_TARGET_DIR:?existing worker target required}"
selection="${1:?CMSG selection.json required}"
out="${2:?new absolute service artifact directory required}"
root=$(cd "$(dirname "$0")/.." && pwd)
[[ "$out" == /* && ! -e "$out" && ! -L "$out" ]]
[[ "$TORJS_SOURCE" == /* && "$ARTI_SOURCE" == /* && "$TORJS_TARGET_DIR" == /* ]]
bindgen="${TORJS_BINDGEN:-wasm-bindgen}"
for tool in cargo node python3 git "$bindgen"; do
  command -v "$tool" >/dev/null || { printf 'Provisioning blocker: missing %s\n' "$tool" >&2; exit 69; }
done
[[ -d "$TORJS_SOURCE/node_modules" && -f "$TORJS_SOURCE/package-lock.json" ]] || {
  echo 'Provisioning blocker: original TorJS npm dependencies/lock missing' >&2; exit 69;
}
[[ ! -e "$TORJS_SOURCE/dist" ]] || { echo 'TorJS checkout must have no previous dist' >&2; exit 65; }
version=$(python3 - "$root/browser/upstream/locks/tor-js-Cargo.lock" <<'PY'
import sys, tomllib
versions = {p['version'] for p in tomllib.load(open(sys.argv[1], 'rb'))['package'] if p['name'] == 'wasm-bindgen'}
if len(versions) != 1: raise SystemExit('expected one pinned TorJS wasm-bindgen version')
print(versions.pop())
PY
)
[[ "$("$bindgen" --version)" == "wasm-bindgen $version" ]] || {
  printf 'Provisioning blocker: TorJS needs wasm-bindgen %s\n' "$version" >&2; exit 69;
}
node --input-type=module - "$selection" "$root" <<'JS'
import {readFile, realpath} from 'node:fs/promises';
const [selection, root] = process.argv.slice(2);
const selected = JSON.parse(await readFile(selection, 'utf8'));
if (await realpath(selected.ctrn.root) !== await realpath(root)) throw new Error('wrong resolved CTRN helper');
JS
export CARGO_TARGET_DIR="$TORJS_TARGET_DIR" CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
[[ "$CARGO_BUILD_JOBS" =~ ^[1-4]$ ]]
export PYTHONDONTWRITEBYTECODE=1 TOR_DIAGNOSTICS=0 TOR_RENEWAL=0 npm_config_offline=true
mkdir "$out"
# apply.py verifies clean isolated checkouts at the original manifest revisions.
python3 "$root/browser/upstream/apply.py" "$TORJS_SOURCE" "$ARTI_SOURCE" service > "$out/patches.json"
cp "$root/browser/upstream/locks/tor-js-Cargo.lock" "$TORJS_SOURCE/Cargo.lock"
cp "$root/browser/upstream/locks/arti-Cargo.lock" "$ARTI_SOURCE/Cargo.lock"
cargo metadata --offline --format-version 1 --manifest-path "$TORJS_SOURCE/Cargo.toml" > "$out/metadata.json"
# Preserve the original allowance for new local Arti edges, never external
# package/version/checksum/dependency changes. Missing cached crates refuse.
python3 - "$root/browser/upstream/locks/tor-js-Cargo.lock" "$TORJS_SOURCE/Cargo.lock" <<'PY'
import sys, tomllib
def external(path):
    return sorted((p for p in tomllib.load(open(path, 'rb'))['package'] if 'source' in p),
                  key=lambda p: (p['name'], p['version'], p['source']))
if external(sys.argv[1]) != external(sys.argv[2]): raise SystemExit('TorJS lock changed external packages')
PY
cargo build --offline --locked --manifest-path "$TORJS_SOURCE/Cargo.toml" \
  -p tor-js --target wasm32-unknown-unknown
"$bindgen" --target web --out-dir "$TORJS_SOURCE/crates/tor-js-wasm/pkg" \
  --out-name tor_js "$CARGO_TARGET_DIR/wasm32-unknown-unknown/debug/tor_js.wasm"
# Same maintained build entry and size-check adjustment as browser-build.sh.
python3 - "$TORJS_SOURCE" <<'PY'
from pathlib import Path
import sys
root = Path(sys.argv[1])
source = (root / 'build.mjs').read_text()
needle = '    verifyGzipSizes,\n'
if source.count(needle) != 1: raise SystemExit('unexpected original TorJS build contract')
(root / 'build.ctrn-fixture.mjs').write_text(source.replace(needle, ''))
PY
(cd "$TORJS_SOURCE" && node build.ctrn-fixture.mjs)
cp "$TORJS_SOURCE/Cargo.lock" "$out/tor-js-Cargo.lock"
cp "$ARTI_SOURCE/Cargo.lock" "$out/arti-Cargo.lock"
cp -R "$TORJS_SOURCE/dist" "$out/dist"
node --input-type=module - "$selection" "$root" "$out" <<'JS'
import {readFile, writeFile, readdir} from 'node:fs/promises';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
const [selection, root, out] = process.argv.slice(2);
async function hashes(root, prefix = '') {
  const entries = [];
  for (const file of await readdir(join(root, prefix), {withFileTypes: true})) {
    const name = prefix ? `${prefix}/${file.name}` : file.name;
    if (file.isDirectory()) entries.push(...Object.entries(await hashes(root, name)));
    else if (file.isFile()) entries.push([name, createHash('sha256').update(await readFile(join(root, name))).digest('hex')]);
    else throw new Error('unexpected artifact symlink or file type');
  }
  return Object.fromEntries(entries.sort(([a], [b]) => a.localeCompare(b)));
}
const selected = JSON.parse(await readFile(selection, 'utf8'));
const receipt = {ctrn_package_id: selected.ctrn.id, stage: 'service',
  upstream_inputs: await hashes(join(root, 'browser/upstream')), dist_files: await hashes(join(out, 'dist'))};
await writeFile(join(out, 'receipt.json'), JSON.stringify(receipt, null, 2) + '\n');
JS
