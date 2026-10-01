//! Tor message adapter. Byte mechanics remain below this interface in Ferry.
use crate::{
    Address, Backend, BoxFuture, Clock, Error, ErrorKind, Listener, MaybeSend, MaybeSync, Node,
};
use crate::{node::bounded, tracked::Generation};
use cfry::{MessageLimits, Peer, Role};
use std::sync::Arc;

/// Runs owned Ferry drivers on the embedding executor.
pub trait Spawn: MaybeSend + MaybeSync {
    /// Drive the future until it terminates.
    fn spawn(&self, future: BoxFuture<'static, ()>);
}
impl<F: Fn(BoxFuture<'static, ()>) + MaybeSend + MaybeSync> Spawn for F {
    fn spawn(&self, future: BoxFuture<'static, ()>) {
        self(future)
    }
}
struct Time(Arc<dyn Clock>);
impl cfry::streams::Clock for Time {
    fn now(&self) -> u64 {
        self.0.now()
    }
    fn sleep_until(&self, deadline: u64) -> cfry::BoxFuture<'_, ()> {
        self.0.sleep_until(deadline)
    }
}
/// Message-only adapter over one independent community's Tor node.
pub struct Messages {
    node: Arc<Node>,
    spawn: Arc<dyn Spawn>,
    clock: Arc<Time>,
    limits: MessageLimits,
}
impl Messages {
    /// Supply the node, executor, monotonic clock and explicit message bounds.
    pub fn new(
        node: Arc<Node>,
        spawn: Arc<dyn Spawn>,
        clock: Arc<dyn Clock>,
        limits: MessageLimits,
    ) -> Result<Self, Error> {
        limits.validate().map_err(failure)?;
        Ok(Self {
            node,
            spawn,
            clock: Arc::new(Time(clock)),
            limits,
        })
    }
    /// Largest opaque message and reply.
    pub fn max_payload(&self) -> usize {
        self.limits.max_payload
    }
    async fn peer(&self, to: &Address) -> Result<(Peer, Arc<Generation>), Error> {
        let generation = self.node.generation()?;
        let io = self.node.dial(to).await?;
        let (peer, driver) =
            Peer::new(io, Role::Dialer, self.clock.clone(), self.limits).map_err(failure)?;
        self.spawn.spawn(driver);
        Ok((peer, generation))
    }
    /// Submit once through an onion circuit; never retry an uncertain write.
    pub async fn app_message(&self, to: &Address, payload: &[u8]) -> Result<(), Error> {
        if payload.len() > self.max_payload() {
            return Err(crate::LIMIT);
        }
        let (peer, generation) = self.peer(to).await?;
        bounded(&*self.clock.0, &generation, self.limits.timeout_ms, async {
            peer.app_message(payload).await.map_err(failure)
        })
        .await
    }
    /// Submit one bounded call and return its opaque reply on the same circuit.
    pub async fn app_call(&self, to: &Address, payload: &[u8]) -> Result<Vec<u8>, Error> {
        if payload.len() > self.max_payload() {
            return Err(crate::LIMIT);
        }
        let (peer, generation) = self.peer(to).await?;
        bounded(&*self.clock.0, &generation, self.limits.timeout_ms, async {
            peer.app_call(payload).await.map_err(failure)
        })
        .await
    }
    /// Publish one onion service and accept complete messages.
    pub async fn listen(&self) -> Result<MessageListener, Error> {
        let generation = self.node.generation()?;
        Ok(MessageListener {
            generation,
            listener: self.node.listen().await?,
            spawn: self.spawn.clone(),
            clock: self.clock.clone(),
            limits: self.limits,
        })
    }
}
/// An onion listener yielding messages; no byte I/O escapes it.
pub struct MessageListener {
    generation: Arc<Generation>,
    listener: Box<dyn Listener>,
    spawn: Arc<dyn Spawn>,
    clock: Arc<Time>,
    limits: MessageLimits,
}
impl MessageListener {
    /// Opaque Tor endpoint to publish in the current community.
    pub fn address(&self) -> &Address {
        self.listener.address()
    }
    /// Receive one bounded message or call with a one-use reply capability.
    pub async fn next(&mut self) -> Result<Received, Error> {
        loop {
            let io = self.listener.accept().await?;
            let (peer, driver) =
                Peer::new(io, Role::Listener, self.clock.clone(), self.limits).map_err(failure)?;
            self.spawn.spawn(driver);
            // A malformed or idle peer loses only its connection, not our onion listener.
            if let Ok(message) = bounded(
                &*self.clock.0,
                &self.generation,
                self.limits.timeout_ms,
                async { peer.next().await.map_err(failure) },
            )
            .await
            {
                return Ok(match message {
                    cfry::Received::Message(payload) => Received::Message(payload),
                    cfry::Received::Call { payload, reply } => Received::Call {
                        payload,
                        reply: Reply {
                            inner: reply,
                            generation: self.generation.clone(),
                            clock: self.clock.clone(),
                            timeout_ms: self.limits.timeout_ms,
                        },
                    },
                });
            }
        }
    }
}
/// A complete message or a call whose reply belongs to the original Tor generation.
pub enum Received {
    /// Opaque one-way payload; no application acknowledgement is implied.
    Message(Vec<u8>),
    /// Opaque call and a one-use reply.
    Call {
        /// Bounded request bytes.
        payload: Vec<u8>,
        /// Revoked by stop, network loss or restart of the receiving node.
        reply: Reply,
    },
}
/// A one-use response bound to the original call and Tor generation.
pub struct Reply {
    inner: cfry::Reply,
    generation: Arc<Generation>,
    clock: Arc<Time>,
    timeout_ms: u64,
}
impl Reply {
    /// Submit once while the original Tor generation is live. Local completion
    /// never proves remote receipt. A stopped generation always returns Closed.
    pub async fn send(self, payload: &[u8]) -> Result<(), Error> {
        bounded(&*self.clock.0, &self.generation, self.timeout_ms, async {
            self.inner.send(payload).await.map_err(failure)
        })
        .await
    }
}
/// Map coarse Ferry failures without exposing dependency diagnostics or content.
pub fn failure(error: cfry::Error) -> Error {
    let kind = match error.kind() {
        cfry::ErrorKind::Closed => ErrorKind::Closed,
        cfry::ErrorKind::Limit => ErrorKind::Limit,
        cfry::ErrorKind::Timeout => ErrorKind::Timeout,
        cfry::ErrorKind::Protocol => ErrorKind::Protocol,
    };
    Error::new(kind, "Tor message failed")
}
