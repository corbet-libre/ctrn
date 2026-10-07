#!/usr/bin/env bash
# Disposable GitHub runner tooling; never run on an application host.
set -euo pipefail
root="$HOME/.cache/ctrn-tools"
mkdir -p "$root"
# The cached executable is dynamically linked; each fresh runner needs these
# runtime libraries even when compilation itself is a cache hit.
# Crow path (job-scoped, no host apt): the Crow runner always provides
# CI_TOR_LIB_OUT/CI_TOR_LIB_DEV from pinned nix (libevent, openssl, zlib) and
# executes this script inside the pinned mkShell, so configure finds the
# headers/libs via the shell environment and no installer runs.
if [ -n "${CI_TOR_LIB_OUT:-}" ] && [ -n "${CI_TOR_LIB_DEV:-}" ]; then
  : # Crow: Nix shell already provides libevent/openssl/zlib; nothing to install.
else
  # Legacy Ubuntu path (outside Crow only): original GitHub-runner installer.
  sudo apt-get update -qq
  sudo apt-get install -y --no-install-recommends libevent-dev libssl-dev zlib1g-dev
fi
if ! test -x "$root/bin/tor"; then
  curl -A 'transport-ci/1.0' -fsSL https://dist.torproject.org/tor-0.4.9.12.tar.gz -o "$RUNNER_TEMP/tor.tar.gz"
  printf '%s  %s\n' c0d307c9dcdaee4848a8ca53e9d6c4ec92823e4f30be12790b0fbddfc6515f5b "$RUNNER_TEMP/tor.tar.gz" | sha256sum --check
  tar -xzf "$RUNNER_TEMP/tor.tar.gz" -C "$RUNNER_TEMP"
  (
    cd "$RUNNER_TEMP/tor-0.4.9.12"
    ./configure --prefix="$root" --disable-dependency-tracking --disable-asciidoc --disable-unittests --disable-manpage --disable-html-manual --disable-lzma --disable-zstd --disable-system-torrc
    make -j2
    make install
  )
fi
if ! test -d "$root/chutney/.git"; then
  git clone https://gitlab.torproject.org/tpo/core/chutney.git "$root/chutney"
  git -C "$root/chutney" checkout --detach 6cc158868d722e652975cb4efd5b278d95ff2fbb
fi
# A venv is bound to the interpreter and HOME that created it. A cache filled by
# another workflow (different HOME or interpreter path) leaves a "bad interpreter"
# python, so key the venv on both and rebuild whenever the check or key fails.
venv_key="$HOME $(command -v python3) $(python3 -c 'import sys; print(sys.version)')"
if ! { test -x "$root/venv/bin/python" \
    && "$root/venv/bin/python" -c '' >/dev/null 2>&1 \
    && test "$(cat "$root/venv/.ctrn-venv-key" 2>/dev/null)" = "$venv_key"; }; then
  rm -rf "$root/venv"
  python3 -m venv "$root/venv"
  printf '%s' "$venv_key" > "$root/venv/.ctrn-venv-key"
fi
"$root/venv/bin/pip" install "$root/chutney"
"$root/bin/tor" --version
