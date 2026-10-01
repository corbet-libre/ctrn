//! Tor-internal byte I/O contracts. Mesh consumes complete messages.
use crate::{Address, Capabilities, Error, Scheme};
use async_trait::async_trait;
pub use cfry::{BoxStream, ByteStream, MaybeSend, MaybeSync};
/// One network leaf: listen and dial by [`Address`], declare [`Capabilities`].
///
/// A backend serves exactly one [`Scheme`]. It never decides fallback, never
/// interprets payloads, and reports errors with an [`crate::ErrorKind`] that lets the
/// facade distinguish "this network is down" ([`crate::ErrorKind::Network`]) from
/// "this peer is unreachable" ([`crate::ErrorKind::Unreachable`]).
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
pub trait Backend: MaybeSend + MaybeSync {
    /// The address scheme this backend serves.
    fn scheme(&self) -> Scheme;

    /// What this backend guarantees. Must be stable for the backend's lifetime.
    fn capabilities(&self) -> Capabilities;

    /// Start accepting inbound streams. The listener's address is what the
    /// member publishes (for example in a signed address list).
    async fn listen(&self) -> Result<Box<dyn Listener>, Error>;

    /// Open a stream to `address`, which must use this backend's scheme.
    async fn dial(&self, address: &Address) -> Result<BoxStream, Error>;
}

/// Accepts inbound streams at one published address.
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
pub trait Listener: MaybeSend {
    /// The address peers dial to reach this listener.
    fn address(&self) -> &Address;

    /// Wait for the next inbound stream. An error of kind
    /// [`crate::ErrorKind::Closed`] means the listener (for example its route) is
    /// gone and a new one must be created and republished.
    async fn accept(&mut self) -> Result<BoxStream, Error>;
}
