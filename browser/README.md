# Browser Tor adapter

`createTorJsBackend(options)` is the transport-neutral browser port: `dial`
accepts opaque `{scheme, bytes}` addresses, `listen` returns an address and an
`accept` method, `health` reports Ready/Degraded/Stopped, and `network_changed`
or `stop` revokes owned I/O. Its capability object claims byte streams only.
Ferry's browser framing accepts these internal raw streams. Mesh's public member
interface consists of bounded messages and calls.

The lower platform factory `createTorJsOnionNode` is extracted from cmsg's browser Tor integration. It
returns bounded raw byte streams (`read`, `write`, `close`); framing lives in
Ferry beneath Tor. Explicit clock, storage, gateway list, loader and cancellation signal
are supplied by the embedding runtime. Concurrent pending dials count against
the stream cap. Stop rejects pending operations and disposes late results.

Build the pinned TorJS service patches in `upstream/` and generate ctrn's wasm
bindings into `browser/pkg/`. The stock npm TorJS artifact is not accepted.
The `load` capability is trusted runtime configuration, never peer input.
The production build has no private-network selector. CI applies the separate
`test-network` stage with signed private authorities and loopback-only relays.

The original TorJS gateway patches enforce relay allowlisting, bounded KPS
parsing and loopback-test opt-in; no gateway is deployed by this repository.
The required `scope` is 32 opaque bytes. The Vault `identity.onionKey(scope)`
capability returns an owned 32-byte onion seed, independent for each community.
ctrn clears that buffer after import; the Rust copy uses Zeroizing and Arti's
memory key store. Only the scoped onion key enters TorJS, never a holder/root
secret. The deterministic `scoped_identity.py` overlay requires this import and
removes the legacy key-generating host API. Restart with the same Vault key
restores the onion identity and republishes reachability. Do not reuse a node
or storage namespace between communities.
