# Browser evidence and target contract (ctrn browser path)

> Configured evidence vs executed evidence: this document maps configured
> gates, selectors and artifacts. Passing execution results live in CI
> artifacts, not in this document. Source eligible for a browser build is
> not a verified browser build.

## 1. Browser target

The browser path is the wasm parser plus JS factories plus
caller-supplied transport, not a compiled-in Tor client
([lib.rs](../src/lib.rs), [browser.rs](../src/browser.rs), [tor-streams.mjs](../browser/tor-streams.mjs), [browser README](../browser/README.md)):

- The wasm-bindgen/JavaScript export surface is only the checked endpoint
  parser (`BrowserEndpoint::new` / `from_bytes` / `bytes` / `host` / `port`;
  bad input maps to `ctrn:InvalidAddress`) ([browser.rs](../src/browser.rs)).
  The ordinary Rust `Node` / `Backend` / `Listener` / `messages` ports are
  ungated by target in the same crate, so they remain source-targeted to
  wasm; only the Arti driver module is `not(wasm32)`-gated
  ([lib.rs](../src/lib.rs)).
- `createTorJsOnionNode` is the lower factory (bounded raw `read` / `write`
  / `close`); `createTorJsBackend` is the neutral port (opaque `scheme` /
  `bytes`, `health`, `network_changed`, `stop`; `dht: false`)
  ([tor-streams.mjs](../browser/tor-streams.mjs)).
- Framing and stream lifecycle belong to cfry (Ferry) below ctrn, not to
  Mesh: the internal port is `cfry::BoxStream`, and the browser contract
  consumes raw streams through Ferry's neutral browser framing module
  ([AGENTS.md](../AGENTS.md), [CONTRACT](CONTRACT.md), [browser-contract.mjs](../.ci/browser-contract.mjs)).
- The caller supplies `gateway` list, `storage`, 32-byte `scope`, Vault
  `identity.onionKey(scope)`, `load` TorJS loader, `clock`, abort `signal`;
  only the scoped 32-byte seed enters TorJS and both transfer buffers are
  wiped ([tor-streams.mjs](../browser/tor-streams.mjs), [browser README](../browser/README.md)).
- The message port (`messages::Messages`: `app_message`, `app_call`,
  listener, one-use `Reply`) sits above the cfry byte-stream port; local
  flush is not acknowledgement; no retry, fallback, queue or policy
  ([CONTRACT](CONTRACT.md), [messages.rs](../src/messages.rs)).

## 2. Native Arti vs. wasm inventory

- Native (`cfg(not(wasm32))`) compiles Arti 0.46 (`arti-client`,
  `tor-hsservice`, `tor-hscrypto`, `tor-keymgr`, `tor-rtcompat`,
  `tor-proto`, `tor-cell`, `safelog`, `tokio`, `tor-config`,
  `tor-guardmgr`); `wasm32` declares only `wasm-bindgen`
  ([Cargo.toml](../Cargo.toml), [lib.rs](../src/lib.rs)).
- Native owns bootstrap, isolated outgoing handles, publication with
  readiness wait, port-443-only `BEGIN` accept, bounded handshakes,
  memory-forced keystore and full vanguards ([arti.rs](../src/arti.rs), [CONTRACT](CONTRACT.md), [README](../README.md)).
- Full vanguards is the implementation setting and remains under scope
  review, not decided policy ([README](../README.md)). No direct IP/DNS
  dialling, no fallback, no retry after unknown write, no MLS/mailbox/DHT
  interpretation ([arti.rs](../src/arti.rs), [CONTRACT](CONTRACT.md)).
- Pinned inputs: TorJS `65bb21d536a405ba706689ca384fad2ee25e60a7`, Arti
  fork `2be5b51e895a687d1e7fc3ce1c01896730bcb9d3`, staged
  patches/overlays in `upstream/` via `apply.py` (`client` / `streams` /
  `service` / `test-network`; production uses the service stage) with
  committed lockfiles ([manifest.json](../browser/upstream/manifest.json), [apply.py](../browser/upstream/apply.py), [browser-build.sh](../.ci/browser-build.sh)).
- Gateway patches enforce relay allowlisting, bounded KPS parsing and
  loopback-test opt-in; no gateway is deployed by this repository
  ([browser README](../browser/README.md)).

## 3. Evidence tiers (do not conflate)

- Controlled-memory framing: native/wasm lifecycle suites are configured
  to exercise bounded memory byte streams and controlled faults
  ([contracts.rs](../tests/contracts.rs), [contracts.mjs](../browser/contracts.mjs), [CONTRACT](CONTRACT.md)); no passing execution result is recorded here.
- Private-Tor native / HTTPS-gateway evidence: disposable signed network
  (C Tor plus pinned Chutney), native 128-frame probe, HTTPS browser gate
  (non-relay exact-403 canary with zero TCP connections, independent onion
  services, 128 framed echoes, loss/cancellation, Vault-identity restart)
  ([private-network.py](../.ci/private-network.py), [native-coverage.sh](../.ci/native-coverage.sh), [browser-contract.mjs](../.ci/browser-contract.mjs), [browser-driver.mjs](../.ci/browser-driver.mjs), [CONTRACT](CONTRACT.md)).
- Public volunteer-network (Snowflake/WebTunnel-style) outbound
  observations: no selector, fixture or patch exists here (no such source;
  browser reach without own infrastructure is the recorded open question)
  ([README](../README.md), [CONTRACT](CONTRACT.md)). Needs execution per
  section 5; no live-network claim is made.
- Listener/hosting/DHT: capabilities declare `dht: false`, no offline
  delivery, no datagrams ([tor-streams.mjs](../browser/tor-streams.mjs), [node.rs](../src/node.rs), [capabilities.rs](../src/capabilities.rs)); "No DHT ... [is] claimed" ([CONTRACT](CONTRACT.md)); operator bootstrap stores no DHT records ([README](../README.md)). Successful outbound request/response must never be read as browser-hosted onion-service or DHT acceptance; those need separate gates (public-Tor/browser evidence before release; device-node DHT restore) ([README](../README.md), [CONTRACT](CONTRACT.md), [CI](CI.md)).

## 4. Configured selectors and provenance (execution in CI)

- `cargo test --locked --all-features`; `cargo check --locked
  --target wasm32-unknown-unknown --lib`; wasm vectors `cargo test
  --locked --target wasm32-unknown-unknown --no-default-features --test
  contracts --test messages` ([ci.yml](../.github/workflows/ci.yml)).
- TorJS checks: `cargo test -p tor-js-gateway tunnel::tests::`,
  `config::tests::`, `node --test test/unit/kpsGateway.test.mjs`
  ([browser-build.sh](../.ci/browser-build.sh)).
- Browser entry `runTorRuntimeContract()` (vectors, non-relay 403,
  two-client bootstrap/publication, malformed refusal, 128 duplex frames,
  route-loss revocation, restart identity, zero-canary check), evaluated in
  headless Chromium over local HTTPS with external requests blocked
  ([browser-contract.mjs](../.ci/browser-contract.mjs), [browser-driver.mjs](../.ci/browser-driver.mjs)).
- Provenance as configured: `BROWSER_EVIDENCE` JSON (`source:
  CI_COMMIT_SHA`, `network: private`, browser/runtime versions,
  canary/external-request fields) plus `.failure.json` on failure, uploaded
  as `browser-tor-evidence`; native probe under `private-tor-evidence` /
  `native-coverage`; browser job runs after `resolve` and `check`
  ([browser-driver.mjs](../.ci/browser-driver.mjs), [ci.yml](../.github/workflows/ci.yml)).
- Coverage gate is exact 100% line and branch over handwritten production
  code including the real probe; browser qualification stays independent
  ([CI](CI.md), [CONTRACT](CONTRACT.md)).

## 5. Prerequisites and gaps (reported, not changed)

- Execution prerequisites as configured: a CI worker, headless Chromium,
  pinned tool caches, pinned Chutney revision, loopback-only relays, local
  HTTPS certificate, and the `TOR_*` / `BROWSER_*` / `HTTPS_*` wiring
  ([ci.yml](../.github/workflows/ci.yml), [private-network.py](../.ci/private-network.py)).
- Gaps: no public-Tor/browser release-evidence selector; no DHT
  restore/churn selector (external to hosted workflow); no
  Snowflake/WebTunnel selector; production build has no private-network
  selector (`test-network` stage is CI-only) ([CI](CI.md), [browser README](../browser/README.md), [browser-build.sh](../.ci/browser-build.sh)).
- Source eligible is not verified browser build; a blocked implementation
  step is not an impossible Tor protocol claim.
