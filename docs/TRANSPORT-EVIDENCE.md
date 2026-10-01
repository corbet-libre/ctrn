# Transport experiments

The required private-network jobs use disposable signed authorities and actual
Arti onion circuits. Native and browser results are separate: native tests drive
the bounded message/call API, while the HTTPS browser fixture exercises the
TorJS byte adapter and Ferry Wasm framing, relay-only gateway refusal, loss and
fresh-runtime scoped identity restoration. Browser frame evidence does not prove
native/browser complete-message interoperability or a Mesh browser DHT runtime.

The separate `public-tor` experiment uses default public Arti configuration for
two independent native nodes. It checks bounded one-way messages, calls including
empty and maximum payloads, reverse calls and refusal after route invalidation.
The following serial browser job reuses the same tested TorJS/Arti overlays and
browser contract through a disposable loopback gateway. The maintained gateway's
normal public directory synchronizer supplies its public relay allowlist; there
are no private authorities, cached private consensus or local-target opt-in.
Browser onion seeds come from Web Crypto and persist only within the fixture for
its restart check. No addresses, seeds, payloads or upstream gateway logs are
included in public experiment artifacts. Browser failures retain coarse stages
and refusal counters.

A public network failure stays a failed experiment; private-network success is
not substituted for it. Neither experiment establishes DHT routing, record
retention, production gateway availability, load capacity or end-to-end member
recovery. No gateway or Tor relay is deployed by these workflows. The workflows
resolve one Cargo snapshot, share it across serial jobs and retain it alongside
structured evidence. Maintained gateway source:
https://github.com/privacy-ethereum/tor-js/blob/65bb21d536a405ba706689ca384fad2ee25e60a7/crates/tor-js-gateway/src/main.rs
