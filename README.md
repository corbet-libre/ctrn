# ctrn

Tor onion transport under Mesh, using Arti. The adapter is payload agnostic;
it never dials peers directly, resolves peer DNS, interprets payloads or stores mail.

## Scope

### Purpose

ctrn is the Tor transport backend under Mesh, providing bootstrap, anonymous onion hosting and dialling, and network health, serving as the launch transport and remaining as a full backup with Veilid-compatible structures.

### Owns

Native and WebAssembly operation using Arti, including bootstrap, onion service publication, and dialling. One onion identity per community from a Vault capability, with onion endpoint validation inside the adapter. A browser gateway client that acts only as a byte pipe and never as a Tor node. A complete-message port over cfry Ferry for Mesh, plus Tor analogues for missing features built with Veilid semantics.

### Never

No direct IP or DNS connections to peers and no fallback to direct transport. Does not own MLS, offline mailboxes, or DHT record claims. Does not expose Tor internals above Mesh and does not reuse one onion identity across communities. Does not host onion services for member traffic to services, which uses HTTPS by default. Does not retry after an unknown write outcome.

### States

Stopped becomes Bootstrapping becomes Ready. Route or runtime loss leads to Degraded, Reconnecting, or Failed. Stopping closes all streams and withdraws reachability.

### Test obligations

Real native and browser onion round trips on a private Tor network, with malformed endpoints refused and the browser HTTPS gateway refusing non-relay targets. Restart and route loss close the affected streams, and Tor failure reports Unavailable without falling back to direct transport. Readiness includes bootstrap and onion publication, with real one-to-one MLS over Tor and separate public-network browser evidence before release. Shared obligations apply: stable Rust with identical native and WebAssembly test vectors, an explicit state machine with injected clock, randomness, storage, and network ports, full line and branch coverage over real round trips with injected delay, duplication, loss, cancellation, clock regression, corruption, and storage conflicts, per-community isolation of keys, transport identities, sessions, and stores, bounded bytes, parsing, queues, and work with no identifiers, plaintext, or secrets in errors, reuse of maintained third-party code with no own crypto, and no personal identifiers in outbound requests.

## Reuse and maintained implementations

- [Arti 0.46](https://docs.rs/arti-client/0.46.0/arti_client/): Rust Tor bootstrap,
  onion client/service, circuit isolation, full vanguards and ephemeral keystore.
- Existing cmsg `src/transport.rs`: exact v3 endpoint checksum validation.
- Existing cmsg embedded-onion/browser experiments: bounded rendezvous handling,
  service readiness and pinned TorJS/browser gateway patches.
- [Ferry (`cfry`)](https://github.com/corbet-foss/cfry): bounded messages,
  partial byte I/O, backpressure, framing and yamux lifecycle.
- Tor owns its low-level futures-io port; Mesh adapts the message port downward.
- C Tor plus the Tor Project's Chutney: signed private-network CI fixture.

[Contract](docs/CONTRACT.md) describes API, states and current validation scope.
LGPL-3.0-only WITH LGPL-3.0-linking-exception; see [LICENSE.md](LICENSE.md).
