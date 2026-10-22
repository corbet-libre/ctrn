//! Tor onion streams with explicit lifecycle, scoped identity and bounded I/O.
#![forbid(unsafe_code)]
#[cfg(all(feature = "arti", not(target_arch = "wasm32")))]
pub mod arti;
#[cfg(target_arch = "wasm32")]
pub mod browser;
mod client;
mod endpoint;
pub mod messages;
mod node;
mod snowflake;
pub use cfry::MessageLimits;
pub use messages::{Received, Reply};
mod address;
mod capabilities;
mod error;
mod io;
mod locking;
mod tracked;
pub use address::{Address, MAX_ADDRESS_BYTES, Scheme};
pub use async_trait::async_trait;
pub use capabilities::{Capabilities, LatencyClass};
pub use client::{CLIENT_ONLY, ClientOnly};
pub use endpoint::{OnionEndpoint, TOR3, scheme};
pub use error::{Error, ErrorKind};
pub use io::{Backend, BoxStream, ByteStream, Listener, MaybeSend, MaybeSync};
pub use node::{Clock, Limits, Network, Node, Scope, State};
#[cfg(not(target_arch = "wasm32"))]
/// An asynchronous operation supplied by the embedding runtime.
pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;
#[cfg(target_arch = "wasm32")]
/// An asynchronous operation supplied by the browser runtime.
pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + 'a>>;
pub(crate) const CLOSED: Error = Error::new(ErrorKind::Closed, "Tor scope closed");
pub(crate) const NETWORK: Error = Error::new(ErrorKind::Network, "Tor unavailable");
pub(crate) const LIMIT: Error = Error::new(ErrorKind::Limit, "Tor resource limit");
pub(crate) const TIMEOUT: Error =
    Error::new(ErrorKind::Timeout, "Tor deadline or clock regression");
