//! Native and wasm vectors against the real lifecycle and controlled byte I/O.
use ctrn::async_trait;
use ctrn::{
    Address, Backend, BoxFuture, BoxStream, Clock, Error, ErrorKind, Limits, Listener, Network,
    Node, OnionEndpoint, Scope, State,
};
use futures::{
    FutureExt,
    io::{AsyncReadExt, Cursor},
};
use sha3::{Digest, Sha3_256};
use std::{
    future::Future,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
};
fn endpoint() -> OnionEndpoint {
    let mut bytes = vec![7; 32];
    let mut hash = Sha3_256::new();
    hash.update(b".onion checksum");
    hash.update(&bytes);
    hash.update([3]);
    bytes.extend_from_slice(&hash.finalize()[..2]);
    bytes.push(3);
    OnionEndpoint::parse(
        &(data_encoding::BASE32_NOPAD.encode(&bytes).to_lowercase() + ".onion"),
        443,
    )
    .unwrap()
}
#[derive(Default)]
struct Time {
    tick: AtomicU64,
    wake: Mutex<Option<Waker>>,
}
impl Clock for Time {
    fn now(&self) -> u64 {
        self.tick.load(Ordering::SeqCst)
    }
    fn sleep_until(&self, deadline: u64) -> BoxFuture<'_, ()> {
        Box::pin(futures::future::poll_fn(move |cx| {
            *self.wake.lock().unwrap() = Some(cx.waker().clone());
            if self.now() >= deadline {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }))
    }
}
struct WireNetwork {
    ready: AtomicBool,
    stall: AtomicBool,
    calls: AtomicUsize,
    scope: Mutex<Option<Scope>>,
}
impl WireNetwork {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            ready: AtomicBool::new(false),
            stall: AtomicBool::new(false),
            calls: AtomicUsize::new(0),
            scope: Mutex::new(None),
        })
    }
}
struct Listen(Address);
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch="wasm32",async_trait(?Send))]
impl Listener for Listen {
    fn address(&self) -> &Address {
        &self.0
    }
    async fn accept(&mut self) -> Result<BoxStream, Error> {
        futures::future::pending().await
    }
}
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch="wasm32",async_trait(?Send))]
impl Network for WireNetwork {
    async fn start(&self, scope: &Scope) -> Result<(), Error> {
        if self.stall.load(Ordering::SeqCst) {
            futures::future::pending::<()>().await;
        }
        *self.scope.lock().unwrap() = Some(scope.clone());
        self.ready.store(true, Ordering::SeqCst);
        Ok(())
    }
    async fn listen(&self) -> Result<Box<dyn Listener>, Error> {
        Ok(Box::new(Listen(endpoint().address())))
    }
    async fn dial(&self, _: &OnionEndpoint) -> Result<BoxStream, Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.stall.load(Ordering::SeqCst) {
            futures::future::pending::<()>().await;
        }
        Ok(Box::new(Cursor::new(b"real memory bytes".to_vec())))
    }
    fn ready(&self) -> bool {
        self.ready.load(Ordering::SeqCst)
    }
    fn stop(&self) {
        self.ready.store(false, Ordering::SeqCst);
        self.scope.lock().unwrap().take();
    }
}
fn node(net: Arc<WireNetwork>, clock: Arc<Time>) -> Node {
    Node::new(
        net,
        clock,
        Scope([1; 32]),
        Limits {
            streams: 2,
            bootstrap_ms: 10,
            operation_ms: 10,
        },
    )
    .unwrap()
}
fn ready<T>(f: impl Future<Output = T>) -> T {
    f.now_or_never().expect("controlled immediate operation")
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn endpoint_vectors_are_canonical_and_private() {
    let good = endpoint();
    let address = good.address();
    assert_eq!(
        OnionEndpoint::from_address(&address).unwrap().host(),
        good.host()
    );
    for bad in [
        "127.0.0.1",
        "example.com",
        "https://example.com",
        "a.onion",
        "::1",
    ] {
        assert!(OnionEndpoint::parse(bad, 443).is_err());
    }
    assert!(OnionEndpoint::parse(&good.host().to_uppercase(), 443).is_err());
    assert!(OnionEndpoint::parse(good.host(), 0).is_err());
    for i in std::iter::once(0).chain(3..address.bytes().len()) {
        let mut bytes = address.bytes().to_vec();
        bytes[i] ^= 0x80;
        let bad = Address::new(ctrn::scheme(), bytes).unwrap();
        assert!(OnionEndpoint::from_address(&bad).is_err());
    }
    assert!(!format!("{good:?} {address:?} {:?}", Scope([1; 32])).contains(good.host()));
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn lifecycle_capacity_loss_restart_and_scope() {
    let net = WireNetwork::new();
    let n = node(net.clone(), Arc::default());
    assert_eq!(n.health(), State::Stopped);
    assert_eq!(n.scheme().as_str(), "tor");
    assert!(ready(n.dial(&endpoint().address())).is_err());
    ready(n.start()).unwrap();
    assert_eq!(*net.scope.lock().unwrap(), Some(Scope([1; 32])));
    let mut a = ready(n.dial(&endpoint().address())).unwrap();
    let b = ready(n.dial(&endpoint().address())).unwrap();
    assert!(ready(n.dial(&endpoint().address())).is_err());
    let mut bytes = [0; 4];
    assert_eq!(ready(a.read(&mut bytes)).unwrap(), 4);
    assert_eq!(&bytes, b"real");
    drop(b);
    let b = ready(n.dial(&endpoint().address())).unwrap();
    net.ready.store(false, Ordering::SeqCst);
    assert_eq!(n.health(), State::Degraded);
    assert!(ready(a.read(&mut bytes)).is_err());
    drop(b);
    assert!(ready(n.start()).is_err());
    n.stop();
    ready(n.start()).unwrap();
    assert_eq!(n.health(), State::Ready);
    assert!(ready(a.read(&mut bytes)).is_err());
    n.stop();
    n.stop();
    assert_eq!(n.health(), State::Stopped);
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn malformed_targets_never_reach_network() {
    let net = WireNetwork::new();
    let n = node(net.clone(), Arc::default());
    ready(n.start()).unwrap();
    let address = Address::new(ctrn::scheme(), b"127.0.0.1:80".to_vec()).unwrap();
    assert!(ready(n.dial(&address)).is_err());
    assert_eq!(net.calls.load(Ordering::SeqCst), 0);
    assert!(!n.capabilities().dht);
    assert!(!n.capabilities().offline_delivery);
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn cancelled_bootstrap_and_dial_do_not_leave_slots() {
    let net = WireNetwork::new();
    net.stall.store(true, Ordering::SeqCst);
    let n = node(net.clone(), Arc::default());
    assert!(n.start().now_or_never().is_none());
    assert_eq!(n.health(), State::Failed);
    n.stop();
    net.stall.store(false, Ordering::SeqCst);
    ready(n.start()).unwrap();
    net.stall.store(true, Ordering::SeqCst);
    for _ in 0..20 {
        assert!(n.dial(&endpoint().address()).now_or_never().is_none());
    }
    net.stall.store(false, Ordering::SeqCst);
    assert!(ready(n.dial(&endpoint().address())).is_ok());
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn deadlines_stop_and_regression_close_pending_work() {
    let net = WireNetwork::new();
    let clock = Arc::new(Time::default());
    let n = node(net.clone(), clock.clone());
    ready(n.start()).unwrap();
    let mut listener = ready(n.listen()).unwrap();
    assert!(ready(n.listen()).is_err());
    let mut f = Box::pin(listener.accept());
    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    assert!(f.as_mut().poll(&mut cx).is_pending());
    n.stop();
    assert!(matches!(f.as_mut().poll(&mut cx), Poll::Ready(Err(_))));
    drop(f);
    // Access to an expired listener's opaque address must not panic.
    assert!(OnionEndpoint::from_address(listener.address()).is_ok());
    drop(listener);
    ready(n.start()).unwrap();
    net.stall.store(true, Ordering::SeqCst);
    let address = endpoint().address();
    let mut f = Box::pin(n.dial(&address));
    assert!(f.as_mut().poll(&mut cx).is_pending());
    clock.tick.store(10, Ordering::SeqCst);
    assert!(matches!(f.as_mut().poll(&mut cx),Poll::Ready(Err(e)) if e.kind()==ErrorKind::Timeout));
    drop(f);
    net.stall.store(false, Ordering::SeqCst);
    drop(ready(n.dial(&address)).unwrap());
    clock.tick.store(9, Ordering::SeqCst);
    assert!(ready(n.dial(&address)).is_err());
    assert_eq!(n.health(), State::Degraded);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn stale_bootstrap_cannot_revoke_restarted_generation() {
    let net = WireNetwork::new();
    net.stall.store(true, Ordering::SeqCst);
    let n = node(net.clone(), Arc::default());
    let mut old = Box::pin(n.start());
    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    assert!(old.as_mut().poll(&mut cx).is_pending());
    n.stop();
    net.stall.store(false, Ordering::SeqCst);
    ready(n.start()).unwrap();
    drop(old);
    assert_eq!(n.health(), State::Ready);
    assert!(ready(n.dial(&endpoint().address())).is_ok());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn invalid_runtime_budgets_refuse_before_driver_use() {
    for (streams, bootstrap_ms, operation_ms) in [
        (0, 1, 1),
        (1025, 1, 1),
        (1, 0, 1),
        (1, 600001, 1),
        (1, 1, 0),
        (1, 1, 60001),
    ] {
        let network = WireNetwork::new();
        let result = Node::new(
            network.clone(),
            Arc::new(Time::default()),
            Scope([1; 32]),
            Limits {
                streams,
                bootstrap_ms,
                operation_ms,
            },
        );
        assert!(matches!(result,Err(e) if e.kind()==ErrorKind::Limit));
        assert_eq!(network.calls.load(Ordering::SeqCst), 0);
        assert!(!network.ready.load(Ordering::SeqCst));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn malformed_onion_version_checksum_and_alphabet_never_reach_transport() {
    let good = endpoint();
    let mut bytes = data_encoding::BASE32_NOPAD
        .decode(good.host()[..56].to_uppercase().as_bytes())
        .unwrap();
    bytes[34] = 2;
    let changed = data_encoding::BASE32_NOPAD.encode(&bytes).to_lowercase() + ".onion";
    assert!(OnionEndpoint::parse(&changed, 443).is_err());
    bytes[34] = 3;
    bytes[32] ^= 1;
    let changed = data_encoding::BASE32_NOPAD.encode(&bytes).to_lowercase() + ".onion";
    assert!(OnionEndpoint::parse(&changed, 443).is_err());
    let changed = "!".to_owned() + &good.host()[1..];
    assert!(OnionEndpoint::parse(&changed, 443).is_err());
    let changed = Address::new(ctrn::scheme(), vec![1]).unwrap();
    assert!(OnionEndpoint::from_address(&changed).is_err());
    assert_eq!(format!("{}", ctrn::scheme()), "tor");
    assert_eq!(format!("{:?}", ctrn::scheme()), "Scheme(tor)");
    assert_eq!(good.address().scheme().as_str(), "tor");
    for first in ["0", "1", "8", "9", "A", "-", " "] {
        let host = first.to_owned() + &good.host()[1..];
        assert!(OnionEndpoint::parse(&host, 443).is_err());
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn coarse_transport_failures_preserve_io_categories() {
    for (kind, io_kind) in [
        (ErrorKind::InvalidAddress, std::io::ErrorKind::InvalidInput),
        (ErrorKind::Unsupported, std::io::ErrorKind::Unsupported),
        (ErrorKind::Network, std::io::ErrorKind::NotConnected),
        (ErrorKind::Unreachable, std::io::ErrorKind::NotConnected),
        (ErrorKind::Timeout, std::io::ErrorKind::TimedOut),
        (ErrorKind::Closed, std::io::ErrorKind::BrokenPipe),
        (ErrorKind::Limit, std::io::ErrorKind::OutOfMemory),
        (ErrorKind::Protocol, std::io::ErrorKind::InvalidData),
    ] {
        let error = Error::new(kind, "transport unavailable");
        assert_eq!(error.context(), "transport unavailable");
        let public_error = format!("{kind:?}: transport unavailable");
        assert_eq!(error.to_string(), public_error);
        let io: std::io::Error = error.into();
        assert_eq!(io.kind(), io_kind);
        assert_eq!(io.to_string(), public_error);
    }
    for (kind, expected) in [
        (cfry::ErrorKind::Timeout, ErrorKind::Timeout),
        (cfry::ErrorKind::Closed, ErrorKind::Closed),
        (cfry::ErrorKind::Limit, ErrorKind::Limit),
        (cfry::ErrorKind::Protocol, ErrorKind::Protocol),
    ] {
        let public = ctrn::messages::failure(cfry::Error::new(kind, "private diagnostic"));
        assert_eq!(public.kind(), expected);
        assert!(!public.to_string().contains("private diagnostic"));
        assert_eq!(public.context(), "Tor message failed");
    }
}

// Change external lifecycle state at the last clock sample before start commits.
// The real Node still owns all generation and readiness decisions.
struct CompletionClock {
    samples: AtomicUsize,
    node: Mutex<Option<std::sync::Weak<Node>>>,
    network: Arc<WireNetwork>,
    stop: bool,
}
impl Clock for CompletionClock {
    fn now(&self) -> u64 {
        if self.samples.fetch_add(1, Ordering::SeqCst) == 2 {
            if self.stop {
                self.node
                    .lock()
                    .unwrap()
                    .take()
                    .unwrap()
                    .upgrade()
                    .unwrap()
                    .stop();
            } else {
                self.network.ready.store(false, Ordering::SeqCst);
            }
        }
        0
    }
    fn sleep_until(&self, _: u64) -> BoxFuture<'_, ()> {
        Box::pin(futures::future::pending())
    }
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn completed_bootstrap_cannot_override_stop_or_lost_readiness() {
    for stop in [false, true] {
        let network = WireNetwork::new();
        let clock = Arc::new(CompletionClock {
            samples: AtomicUsize::new(0),
            node: Mutex::new(None),
            network: network.clone(),
            stop,
        });
        let node = Arc::new(
            Node::new(
                network.clone(),
                clock.clone(),
                Scope([1; 32]),
                Limits {
                    streams: 2,
                    bootstrap_ms: 10,
                    operation_ms: 10,
                },
            )
            .unwrap(),
        );
        *clock.node.lock().unwrap() = Some(Arc::downgrade(&node));
        assert_eq!(ready(node.start()).unwrap_err().kind(), ErrorKind::Network);
        assert_eq!(
            node.health(),
            if stop { State::Stopped } else { State::Failed }
        );
        assert!(!network.ready());
        node.stop();
        ready(node.start()).unwrap();
        let mut stream = ready(node.dial(&endpoint().address())).unwrap();
        let mut bytes = [0; 4];
        assert_eq!(ready(stream.read(&mut bytes)).unwrap(), 4);
        assert_eq!(&bytes, b"real");
    }
}
