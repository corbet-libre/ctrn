# ctrn

Tor onion transport under Mesh, using Arti. The adapter is payload agnostic;
it never dials peers directly, resolves peer DNS, interprets payloads or stores mail.

## Scope

**Purpose and home.** The Tor backend beneath Mesh: bootstrap, anonymous onion
hosting/dialling and network health. Tor is the launch backend and remains a full
backup when the separate Veilid backend qualifies.

**Owns.** Native Arti and browser Tor integration, community-scoped onion identity
from a Vault capability, endpoint validation, and a complete-message port over
Ferry. The browser gateway carries encrypted transport bytes, never plaintext.

**Never.** Connect directly to peer IP/DNS, select fallback, retry uncertain writes,
interpret MLS or records, store mail, or reuse one onion identity across communities.
Operator bootstrap services store no DHT records and are tied to no community.

**States and ports.** Stopped → Bootstrapping → Ready; loss leads to failure and
withdraws reachability. `Node` lifecycle/health plus `messages::Messages` provide
bounded message/call/listener operations. Byte I/O stays beneath the message API.
Stopping a node revokes every operation and one-use reply from that generation.

**Invariants and tests.** No direct fallback or plaintext logging. Independent native
and browser private-Tor round trips, endpoint refusal, route loss/restart, HTTPS
gateway relay restrictions and a zero direct-peer socket canary. Public-network
transport evidence and device-node DHT restore need separate verification; format
and private-network tests do not prove either. Full Vanguards is the current
implementation setting and remains under scope review, not a newly decided policy.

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
- Browser entry into Tor: our own Snowflake client (`src/snowflake`), written
  in safe Rust from the Snowflake protocol and the Tor Project's BSD-licensed
  Go client. Browsers cannot open TCP, so Arti dials the Tor Project's
  Snowflake bridges and each dial travels over WebRTC through a volunteer proxy
  matched by the Tor Project broker; no gateway or relay of ours is involved.
  Layers as in the reference: smux v2 stream, KCP ([`kcp`](https://crates.io/crates/kcp)),
  encapsulation, data channel; the KCP session survives proxy churn. TorJS
  receives bridge lines and a socket provider; Arti's channel deadline is
  raised for browser builds because a proxy set-up takes longer than its
  native five seconds (`browser/upstream/*bridges*`, `*snowflake-timeout*`).

[Contract](docs/CONTRACT.md) describes API, states and current validation scope.
LGPL-3.0-only WITH LGPL-3.0-linking-exception; see [LICENSE.md](LICENSE.md).

Incoming client failures follow Arti 0.46's `tor_hsservice::handle_rend_requests`
([upstream helper](https://docs.rs/tor-hsservice/0.46.0/tor_hsservice/fn.handle_rend_requests.html)):
a failed handshake is discarded without ending the onion listener. The same
boundary applies to stream acceptance/rejection. Our 32-circuit admission cap,
30-second request deadline, 64-event work bound, per-dial isolation, and terminal
service shutdown remain enforced.
