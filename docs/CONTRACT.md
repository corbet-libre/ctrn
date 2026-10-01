# Tor stream contract

`Node::new(network, clock, scope, limits)` constructs Stopped. `start` reaches
Bootstrapping then Ready or Failed; cancelled bootstrap fails closed. `health`
checks the injected driver, `network_changed` reaches Degraded and revokes
owned I/O, and `stop` reaches Stopped. Recovery is an explicit stop/start with
a fresh generation; old streams never revive. Native readiness follows completed
bootstrap and Arti's current signed directory, rather than its asynchronous
connection-status summary: a cached bootstrap need not open a channel yet.
Publication waits for a reachable onion service. The embedding runtime reports
route loss explicitly; expiry of the client's usable directory also degrades
health. Arti owns asynchronous teardown and directory-lock acquisition. No automatic fallback exists.

Node implements the Tor-owned low-level `Backend`: `listen`, `dial`, coarse
capabilities and opaque addresses. The internal port is `cfry::BoxStream`,
`futures-io::AsyncRead + AsyncWrite + Unpin`, Send on native. Endpoint version 1
is one version byte, a two-byte big-endian port, and the exact 62-byte lowercase
v3 onion host. Only ctrn interprets it. Validation checks checksum and version
before I/O; IP, DNS, URL, redirect and extra fields are unrepresentable.

The common state machine injects Clock and Network; no hidden clock, store or
network task exists there. It bounds pending plus live streams, concurrent
operations, one listener, bootstrap/publication time, and dial time. Idle accept has no expiry; native rendezvous and stream
handshakes each have a 30-second bound through the injected Arti runtime.
Stop revokes actual byte-stream handles and wakes pending I/O and operations.
Cancellation releases permits; no retry follows an unknown write. Errors and
Debug omit routes, scopes, key material, payloads and dependency diagnostics.

The native driver injects an Arti runtime, explicit state/cache directories,
network config and a Vault `Identity` capability that returns only the exact
scope's onion key. Arti's primary key store is forced to memory and vanguards
to Full. Guard/cache state belongs to the embedding application's scoped store.
The caller supplies independent directories and key capabilities per community;
no root/holder secret is accepted or exported by the Mesh API. The driver uses
Arti 0.46 onion streams directly, with isolated outgoing client handles. Incoming
BEGIN is accepted only on virtual port 443. No plaintext local TCP forwarding
port is opened. Rendezvous handshakes and active request iterators are bounded.

No DHT, offline delivery, datagrams or application acknowledgements are claimed.
Anonymity means Tor's peer-location protection under Tor's threat model, not
resistance to an observer controlling every hop or global timing correlation.
Upstream Arti owns Tor's protocol timing, RNG, circuit tasks and directory cache.
Dropping clients is not a promise of process-wide immediate network silence.

Native/wasm lifecycle vectors run against real bounded memory byte streams and
controlled network faults. Real private Tor integration is a separate CI gate;
private relays prove interoperability, never public-network anonymity or scale.

Browser `createTorJsBackend` exposes opaque scheme/bytes addresses, raw byte
I/O, capabilities, health, network_changed and stop. Its lower platform factory
`createTorJsOnionNode` injects the TorJS loader, explicit gateway list,
scoped storage, 32-byte opaque scope, Vault `identity.onionKey(scope)`, clock
and abort signal. `connect` and `listen().accept` return raw `read/write/close`
streams consumed by Ferry's neutral browser framing module. The only imported
secret is an owned 32-byte community onion seed; both the JS transfer buffer
and Rust Vec are wiped. Arti keeps the derived identity in memory. Restart
imports the same Vault capability, republishes the same onion address and
leaves old streams closed. Separate scopes require independent capabilities,
clients and storage namespaces. Peer endpoints are validated in Rust before
TorJS receives them. Browser connection and publication budgets count pending
operations and dispose late results; close cancels pending reads and accepts.

CI builds pinned TorJS and Arti sources with the reviewed cmsg stream, service,
full-vanguards, gateway and publication-renewal patches plus ctrn's scoped-key
import. Production uses the service stage; only the isolated CI artifact uses
private-authority injection and coarse publisher diagnostics. The gateway
refuses every target absent from the signed Tor relay directory. HTTPS browser
CI tests an owned non-relay canary (exact 403, zero TCP connections), independent
onion services, 128 framed echoes, loss/cancellation and Vault identity restart.
Native CI exchanges the same 128 frames through actual Ferry yamux sessions and
asserts one terminal event after loss. These are transport tests with synthetic
participants, not the cmeet toy's credential/MLS acceptance gate.

Public Tor compatibility and the assembled cmeet one-to-one MLS toy remain
separate integration gates. CI's disposable private network does not establish
public-network anonymity, retention, production relay availability or scale.

## Complete message port

`messages::Messages` wraps one `Node` with an injected executor, monotonic clock
and explicit `MessageLimits`. `app_message` submits one bounded opaque payload;
`app_call` returns one bounded reply on that call's original stream. Local flush
is not an application acknowledgement. There is no retry, fallback, durable queue
or application policy here. `MessageListener::next` yields `Received::Message`
or `Received::Call` with a non-cloneable, non-serializable `Reply` consumed by
`send`. The reply keeps its Ferry session alive independently of the temporary
receive handle. Mesh owns its public adapter traits and converts these types.

The revised native private-network probe retains 128 real onion framing round
trips and checks complete messages and request/reply after node restart. Its
exact-head CI is the evidence; compilation alone qualifies neither Tor nor DHT.


Native coverage instruments the real Arti private-network probe and lifecycle
suite in one execution profile. The expensive private Tor round trip runs once;
the separate coverage job only evaluates the retained result after browser
qualification. JSON, LCOV and annotated source reports are retained even when
the probe fails. All handwritten production code remains in the exact line and
branch gates; actual browser qualification remains an independent requirement.
Instrumentation follows [cargo-llvm-cov external tests](https://github.com/taiki-e/cargo-llvm-cov#get-coverage-of-external-tests).


Native branch instrumentation uses current nightly LLVM. Its LCOV export omits
per-function FN/FNDA diagnostics because LLVM23 crashes on an empty function-region
list in the instrumented Arti instantiations. This is LLVM's `-skip-functions`
option: source DA/BRDA counters and their summaries remain complete, as specified
by the [upstream exporter](https://github.com/llvm/llvm-project/blob/main/llvm/tools/llvm-cov/CoverageExporterLcov.cpp).
The raw JSON still contains function details. The strict source gate also checks
the same execution's annotated source; no source or branch is excluded.
