//! Client-only Tor drivers: outbound circuits, never an onion service.
//!
//! A bootstrap client (a browser registration before its vault exists) dials record nodes
//! under a fresh ephemeral identity and must never become reachable: publishing an onion
//! service for that identity would announce a short-lived, linkable endpoint for nothing.
//! [`ClientOnly`] wraps any platform driver and refuses `listen` before the driver sees it.
use crate::{BoxStream, Error, ErrorKind, Listener, Network, OnionEndpoint, Scope, async_trait};
use std::sync::Arc;

/// Refusal of every listen on a client-only scope.
pub const CLIENT_ONLY: Error = Error::new(ErrorKind::Unsupported, "client-only Tor scope");

/// A platform driver that dials only. `listen` is refused without reaching the driver.
pub struct ClientOnly(Arc<dyn Network>);

impl ClientOnly {
    /// Wrap a platform driver; only `start`, `dial`, `ready` and `stop` reach it.
    pub fn new(driver: Arc<dyn Network>) -> Self {
        Self(driver)
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl Network for ClientOnly {
    async fn start(&self, scope: &Scope) -> Result<(), Error> {
        self.0.start(scope).await
    }
    async fn listen(&self) -> Result<Box<dyn Listener>, Error> {
        Err(CLIENT_ONLY)
    }
    async fn dial(&self, endpoint: &OnionEndpoint) -> Result<BoxStream, Error> {
        self.0.dial(endpoint).await
    }
    fn ready(&self) -> bool {
        self.0.ready()
    }
    fn stop(&self) {
        self.0.stop()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct Driver {
        started: AtomicUsize,
        listened: AtomicUsize,
        stopped: AtomicUsize,
    }
    #[cfg_attr(not(target_arch = "wasm32"), async_trait)]
    #[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
    impl Network for Driver {
        async fn start(&self, _: &Scope) -> Result<(), Error> {
            self.started.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        async fn listen(&self) -> Result<Box<dyn Listener>, Error> {
            self.listened.fetch_add(1, Ordering::SeqCst);
            Err(Error::new(ErrorKind::Network, "test driver"))
        }
        async fn dial(&self, _: &OnionEndpoint) -> Result<BoxStream, Error> {
            Err(Error::new(ErrorKind::Unreachable, "test driver"))
        }
        fn ready(&self) -> bool {
            true
        }
        fn stop(&self) {
            self.stopped.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn a_client_only_scope_never_publishes_an_onion_service() {
        let driver = Arc::new(Driver::default());
        let client = ClientOnly::new(driver.clone());
        futures::executor::block_on(async {
            client.start(&Scope([1; 32])).await.expect("start");
            let refused = client.listen().await.err().map(|e| e.kind());
            assert_eq!(refused, Some(ErrorKind::Unsupported));
        });
        assert!(client.ready());
        client.stop();
        assert_eq!(driver.started.load(Ordering::SeqCst), 1);
        assert_eq!(
            driver.listened.load(Ordering::SeqCst),
            0,
            "the driver never saw a listen"
        );
        assert_eq!(driver.stopped.load(Ordering::SeqCst), 1);
    }
}
