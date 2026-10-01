use crate::{
    Address, Backend, BoxFuture, BoxStream, CLOSED, Error, LIMIT, Listener, NETWORK, OnionEndpoint,
    TIMEOUT, scheme, tracked::Generation,
};
use crate::{Capabilities, LatencyClass, MaybeSend, MaybeSync, Scheme, async_trait};
use futures::{FutureExt, future::Abortable};
use std::{
    future::Future,
    sync::{Arc, Mutex, atomic::Ordering},
};

/// An opaque community-local capability namespace, never a public member ID.
#[derive(Clone, PartialEq, Eq)]
pub struct Scope(
    /// Opaque capability namespace supplied by Vault.
    pub [u8; 32],
);
impl std::fmt::Debug for Scope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Scope([redacted])")
    }
}
/// Network lifecycle. Recovery requires a fresh explicit start after stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// No reachability or owned streams.
    Stopped,
    /// Explicit bootstrap is in progress.
    Bootstrapping,
    /// The configured Tor runtime is ready.
    Ready,
    /// Route/runtime loss has revoked all streams.
    Degraded,
    /// Bootstrap failed or was cancelled.
    Failed,
}
/// Finite transport budgets, supplied by the enclosing application.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Pending and open streams together, in 1..=1024.
    pub streams: usize,
    /// Bootstrap/publication bound, in 1..=600000 milliseconds.
    pub bootstrap_ms: u64,
    /// Dial bound, in 1..=60000 milliseconds.
    pub operation_ms: u64,
}
impl Limits {
    fn check(self) -> Result<Self, Error> {
        if !(1..=1024).contains(&self.streams)
            || !(1..=600_000).contains(&self.bootstrap_ms)
            || !(1..=60_000).contains(&self.operation_ms)
        {
            return Err(LIMIT);
        }
        Ok(self)
    }
}
/// Injected monotonic time. No process-global clock is consulted by Node.
pub trait Clock: MaybeSend + MaybeSync {
    /// Monotonic milliseconds.
    fn now(&self) -> u64;
    /// Wake at an exclusive operation deadline.
    fn sleep_until(&self, deadline: u64) -> BoxFuture<'_, ()>;
}
/// Platform Tor driver. The only I/O authority of the lifecycle machine.
/// Drivers must validate configuration, close service handles in `stop`, and
/// use only Tor circuits for `dial`. This is a trusted composition port. Driver
/// polls and stop are serialized; drivers must not synchronously reenter Node.
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch="wasm32",async_trait(?Send))]
pub trait Network: MaybeSend + MaybeSync {
    /// Bootstrap a runtime using the scope's independent storage/key capability.
    async fn start(&self, scope: &Scope) -> Result<(), Error>;
    /// Publish and await readiness of one onion service.
    async fn listen(&self) -> Result<Box<dyn Listener>, Error>;
    /// Dial a validated onion through Tor; never DNS/direct sockets.
    async fn dial(&self, endpoint: &OnionEndpoint) -> Result<BoxStream, Error>;
    /// Coarse runtime health; no identifiers or dependency errors.
    fn ready(&self) -> bool;
    /// Close service reachability and release runtime handles immediately.
    fn stop(&self);
}
struct Control {
    state: State,
    generation: Arc<Generation>,
    last: u64,
}
/// Tor implementation of the existing Mesh backend. State is instance-local.
pub struct Node {
    network: Arc<dyn Network>,
    clock: Arc<dyn Clock>,
    scope: Scope,
    limits: Limits,
    control: Mutex<Control>,
}
impl Node {
    /// Construct stopped, with explicit time, network, namespace and budgets.
    pub fn new(
        network: Arc<dyn Network>,
        clock: Arc<dyn Clock>,
        scope: Scope,
        limits: Limits,
    ) -> Result<Self, Error> {
        let limits = limits.check()?;
        Ok(Self {
            network,
            scope,
            limits,
            control: Mutex::new(Control {
                state: State::Stopped,
                generation: Generation::new(limits.streams),
                last: clock.now(),
            }),
            clock,
        })
    }
    /// Bootstrap. Cancellation fails closed; call stop before trying again.
    pub async fn start(&self) -> Result<(), Error> {
        let generation = {
            let mut c = crate::locking::recover(&self.control);
            if c.state != State::Stopped {
                return Err(NETWORK);
            }
            c.generation = Generation::new(self.limits.streams);
            c.state = State::Bootstrapping;
            c.generation.clone()
        };
        let mut guard = StartGuard {
            node: self,
            generation: generation.clone(),
            complete: false,
        };
        bounded(
            &*self.clock,
            &generation,
            self.limits.bootstrap_ms,
            self.network.start(&self.scope),
        )
        .await?;
        let mut c = crate::locking::recover(&self.control);
        // Every departure from Bootstrapping closes this generation while holding
        // control. A replacement start has a different generation; the old one
        // remains closed. No second state test can add protection here.
        if generation.is_closed() || !self.network.ready() {
            return Err(NETWORK);
        }
        c.state = State::Ready;
        c.last = self.clock.now();
        guard.complete = true;
        Ok(())
    }
    /// Sample health. Loss revokes streams and reachability, never direct fallback.
    pub fn health(&self) -> State {
        self.checked_control().state
    }
    fn checked_control(&self) -> std::sync::MutexGuard<'_, Control> {
        let mut control = crate::locking::recover(&self.control);
        if control.state == State::Ready && !self.network.ready() {
            self.end_control(&mut control, State::Degraded);
        }
        control
    }
    /// The embedding runtime reports route/network loss here exactly once.
    pub fn network_changed(&self) {
        self.end(State::Degraded);
    }
    /// Revoke every stream, pending operation and listener; idempotent.
    pub fn stop(&self) {
        self.end(State::Stopped);
    }
    fn end(&self, state: State) {
        let mut c = crate::locking::recover(&self.control);
        self.end_control(&mut c, state);
    }
    fn end_control(&self, c: &mut Control, state: State) {
        c.state = state;
        c.generation.close();
        self.network.stop();
    }
    pub(crate) fn generation(&self) -> Result<Arc<Generation>, Error> {
        // Sample readiness and select its generation in one critical section,
        // including any degradation caused by the platform health sample.
        let mut c = self.checked_control();
        if c.state != State::Ready {
            return Err(NETWORK);
        }
        let now = self.clock.now();
        if now < c.last {
            drop(c);
            self.network_changed();
            return Err(TIMEOUT);
        }
        c.last = now;
        Ok(c.generation.clone())
    }
}
impl Drop for Node {
    fn drop(&mut self) {
        self.stop();
    }
}
struct StartGuard<'a> {
    node: &'a Node,
    generation: Arc<Generation>,
    complete: bool,
}
impl Drop for StartGuard<'_> {
    fn drop(&mut self) {
        let mut c = crate::locking::recover(&self.node.control);
        if !self.complete
            && c.state != State::Stopped
            && Arc::ptr_eq(&c.generation, &self.generation)
        {
            c.state = State::Failed;
            c.generation.close();
            self.node.network.stop();
        }
    }
}
struct ListenerFlag(Arc<Generation>);
impl Drop for ListenerFlag {
    fn drop(&mut self) {
        self.0.listening.store(false, Ordering::SeqCst);
    }
}
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch="wasm32",async_trait(?Send))]
impl Backend for Node {
    fn scheme(&self) -> Scheme {
        scheme()
    }
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            anonymous: true,
            datagrams: false,
            offline_delivery: false,
            dht: false,
            latency: LatencyClass::Interactive,
        }
    }
    async fn dial(&self, address: &Address) -> Result<BoxStream, Error> {
        let endpoint = OnionEndpoint::from_address(address)?;
        let generation = self.generation()?;
        let permit = generation.permit()?;
        let io = bounded(
            &*self.clock,
            &generation,
            self.limits.operation_ms,
            self.network.dial(&endpoint),
        )
        .await?;
        generation.track(io, permit)
    }
    async fn listen(&self) -> Result<Box<dyn Listener>, Error> {
        let generation = self.generation()?;
        if generation.listening.swap(true, Ordering::SeqCst) {
            return Err(LIMIT);
        }
        let flag = ListenerFlag(generation.clone());
        let raw = bounded(
            &*self.clock,
            &generation,
            self.limits.bootstrap_ms,
            self.network.listen(),
        )
        .await?;
        OnionEndpoint::from_address(raw.address())?;
        Ok(Box::new(OwnedListener {
            address: raw.address().clone(),
            raw: Some(raw),
            generation,
            _flag: flag,
        }))
    }
}
struct OwnedListener {
    address: Address,
    raw: Option<Box<dyn Listener>>,
    generation: Arc<Generation>,
    _flag: ListenerFlag,
}
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch="wasm32",async_trait(?Send))]
impl Listener for OwnedListener {
    fn address(&self) -> &Address {
        &self.address
    }
    async fn accept(&mut self) -> Result<BoxStream, Error> {
        let permit = self.generation.permit()?;
        // Cancellation drops the listener and its onion reachability as well.
        let mut raw = self.raw.take().ok_or(CLOSED)?;
        let (_operation, registration) = self.generation.operation()?;
        let io = Abortable::new(raw.accept(), registration)
            .await
            .map_err(|_| CLOSED)??;
        let io = self.generation.track(io, permit)?;
        self.raw = Some(raw);
        Ok(io)
    }
}
pub(crate) async fn bounded<T>(
    clock: &dyn Clock,
    generation: &Arc<Generation>,
    ms: u64,
    operation: impl Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    let (_operation, registration) = generation.operation()?;
    let start = clock.now();
    let deadline = start.checked_add(ms).ok_or(TIMEOUT)?;
    let timer = clock.sleep_until(deadline).fuse();
    futures::pin_mut!(operation);
    let guarded = futures::future::poll_fn(|cx| generation.poll(operation.as_mut(), cx));
    let future = Abortable::new(guarded, registration).fuse();
    futures::pin_mut!(timer, future);
    let result = futures::select_biased! {_ = timer=>Err(TIMEOUT), result=future=>result.map_err(|_|CLOSED)?};
    if generation.is_closed() {
        return Err(CLOSED);
    }
    let end = clock.now();
    if end < start || end >= deadline {
        return Err(TIMEOUT);
    }
    result
}

#[cfg(all(test, not(target_arch = "wasm32")))]
#[path = "../tests/support/deadline.rs"]
mod deadline_tests;
