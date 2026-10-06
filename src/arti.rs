//! Native Arti adapter. No SOCKS process, exit connection or direct peer socket.
use crate::async_trait;
use crate::{
    Address, BoxFuture, BoxStream, Clock, Error, LIMIT, Listener, NETWORK, Network, OnionEndpoint,
    Scope,
};
use arti_client::{BootstrapBehavior, TorClient, TorClientConfig, config::TorClientConfigBuilder};
use futures::{Stream, StreamExt, stream::SelectAll};
use safelog::DisplayRedacted;
use std::{
    path::PathBuf,
    pin::Pin,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tor_cell::relaycell::msg::{Connected, End, EndReason};
use tor_config::ExplicitOrAuto;
use tor_hscrypto::pk::HsIdKeypair;
use tor_hsservice::{
    HsNickname, RendRequest, RunningOnionService, StreamRequest, config::OnionServiceConfigBuilder,
};
use tor_keymgr::config::ArtiKeystoreKind;
use tor_proto::stream::IncomingStreamRequest;
use tor_rtcompat::{Runtime, SleepProviderExt};
type Service = Mutex<Option<Arc<RunningOnionService>>>;

/// The application's Vault capability. It supplies only this community's onion
/// key to Arti, never a holder/root secret. Arti keeps it in its memory keystore.
pub trait Identity: Send + Sync {
    /// Obtain the key authorized for this exact community-local scope.
    fn onion_key(&self, scope: &Scope) -> Result<HsIdKeypair, Error>;
}
/// Explicit application-owned storage for Arti's guard/cache state. Onion keys
/// are forced into the ephemeral keystore; no implicit home-directory store.
pub struct Directories {
    /// Scope-specific Tor state directory.
    pub state: PathBuf,
    /// Scope-specific directory cache.
    pub cache: PathBuf,
}
/// Native runtime adapter. Supply an Arti runtime, storage and key capability.
pub struct ArtiNetwork<R: Runtime> {
    runtime: R,
    config: TorClientConfig,
    identity: Arc<dyn Identity>,
    client: Mutex<Option<Arc<TorClient<R>>>>,
    scope: Mutex<Option<Scope>>,
    service: Mutex<Option<Weak<Service>>>,
    serial: AtomicU64,
}
impl<R: Runtime> ArtiNetwork<R> {
    /// Build without I/O. The config builder permits a private Tor fixture;
    /// production uses defaults. Storage paths, ephemeral keys and full vanguards
    /// are always enforced after applying the caller's network configuration.
    pub fn new(
        runtime: R,
        mut config: TorClientConfigBuilder,
        directories: Directories,
        identity: Arc<dyn Identity>,
    ) -> Result<Self, Error> {
        if !directories.state.is_absolute()
            || !directories.cache.is_absolute()
            || directories.state == directories.cache
        {
            return Err(LIMIT);
        }
        config
            .storage()
            .state_dir(arti_client::config::CfgPath::new_literal(directories.state));
        config
            .storage()
            .cache_dir(arti_client::config::CfgPath::new_literal(directories.cache));
        config
            .storage()
            .keystore()
            .primary()
            .kind(ExplicitOrAuto::Explicit(ArtiKeystoreKind::Ephemeral));
        config
            .vanguards()
            .mode(ExplicitOrAuto::Explicit(tor_guardmgr::VanguardMode::Full));
        let config = config.build().map_err(|_| NETWORK)?;
        Ok(Self {
            runtime,
            config,
            identity,
            client: Mutex::new(None),
            scope: Mutex::new(None),
            service: Mutex::default(),
            serial: AtomicU64::new(0),
        })
    }
    fn client(&self) -> Result<Arc<TorClient<R>>, Error> {
        crate::locking::recover(&self.client).clone().ok_or(NETWORK)
    }
}
#[async_trait]
impl<R: Runtime> Network for ArtiNetwork<R> {
    async fn start(&self, scope: &Scope) -> Result<(), Error> {
        // Node serializes this lifecycle; each restart gets a fresh memory key store.
        let client = TorClient::with_runtime(self.runtime.clone())
            .config(self.config.clone())
            .bootstrap_behavior(BootstrapBehavior::Manual)
            .create_unbootstrapped_async()
            .await
            .map_err(|error| {
                use arti_client::{ErrorKind as Kind, HasKind};
                // Retain only the public, fieldless category. Formatting the
                // upstream error could expose paths, keys or peer information.
                let context = match error.kind() {
                    Kind::FsPermissions => {
                        "Tor runtime initialization failed: filesystem permissions"
                    }
                    Kind::PersistentStateAccessFailed => {
                        "Tor runtime initialization failed: state access"
                    }
                    Kind::PersistentStateCorrupted => {
                        "Tor runtime initialization failed: state corruption"
                    }
                    Kind::CacheAccessFailed => "Tor runtime initialization failed: cache access",
                    Kind::CacheCorrupted => "Tor runtime initialization failed: cache corruption",
                    Kind::KeystoreAccessFailed => {
                        "Tor runtime initialization failed: keystore access"
                    }
                    Kind::KeystoreCorrupted => {
                        "Tor runtime initialization failed: keystore corruption"
                    }
                    Kind::LocalResourceAlreadyInUse => {
                        "Tor runtime initialization failed: resource already in use"
                    }
                    Kind::LocalResourceExhausted => {
                        "Tor runtime initialization failed: resource exhausted"
                    }
                    Kind::InvalidConfig => {
                        "Tor runtime initialization failed: invalid configuration"
                    }
                    Kind::NoHomeDirectory => "Tor runtime initialization failed: home unavailable",
                    Kind::FeatureDisabled => "Tor runtime initialization failed: feature disabled",
                    Kind::NotImplemented => "Tor runtime initialization failed: not implemented",
                    Kind::ReactorShuttingDown => {
                        "Tor runtime initialization failed: reactor shutdown"
                    }
                    Kind::ArtiShuttingDown => "Tor runtime initialization failed: client shutdown",
                    Kind::BadApiUsage => "Tor runtime initialization failed: API misuse",
                    Kind::Internal => "Tor runtime initialization failed: internal error",
                    _ => "Tor runtime initialization failed",
                };
                Error::new(crate::ErrorKind::Network, context)
            })?;
        client
            .bootstrap()
            .await
            .map_err(|_| Error::new(crate::ErrorKind::Network, "Tor bootstrap failed"))?;
        *crate::locking::recover(&self.scope) = Some(scope.clone());
        *crate::locking::recover(&self.client) = Some(client);
        Ok(())
    }
    fn ready(&self) -> bool {
        crate::locking::recover(&self.client)
            .as_ref()
            .is_some_and(|c| {
                // Bootstrap may use cached, signed directory data without any
                // current channel. BootstrapStatus also requires a connection
                // and can therefore under-report a usable cached client.
                c.dirmgr()
                    .is_ok_and(|directory| directory.timely_netdir().is_ok())
            })
    }
    fn stop(&self) {
        if let Some(service) = crate::locking::recover(&self.service)
            .take()
            .and_then(|s| s.upgrade())
        {
            crate::locking::recover(&service).take();
        }
        crate::locking::recover(&self.client).take();
        crate::locking::recover(&self.scope).take();
    }
    async fn dial(&self, endpoint: &OnionEndpoint) -> Result<BoxStream, Error> {
        let client = self.client()?.isolated_client();
        // OnionEndpoint is the only accepted target. Arti handles DNS-free Tor routing.
        let stream = client
            .connect((endpoint.host(), endpoint.port()))
            .await
            .map_err(|_| crate::Error::new(crate::ErrorKind::Unreachable, "onion unavailable"))?;
        Ok(Box::new(stream))
    }
    async fn listen(&self) -> Result<Box<dyn Listener>, Error> {
        let scope = crate::locking::recover(&self.scope)
            .clone()
            .ok_or(NETWORK)?;
        let key = self.identity.onion_key(&scope)?;
        let serial = self
            .serial
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_add(1))
            .map_err(|_| LIMIT)?;
        let nickname = HsNickname::try_from(format!("ctrn-{serial}")).map_err(|_| NETWORK)?;
        let config = OnionServiceConfigBuilder::default()
            .nickname(nickname)
            .build()
            .map_err(|_| NETWORK)?;
        let (service, requests) = self
            .client()?
            .launch_onion_service_with_hsid(config, key)
            .map_err(|_| Error::new(crate::ErrorKind::Network, "Tor service launch failed"))?
            .ok_or(NETWORK)?;
        let host = service
            .onion_address()
            .ok_or(NETWORK)?
            .display_unredacted()
            .to_string();
        let address = OnionEndpoint::parse(&host, 443)?.address();
        let owner = Arc::new(Mutex::new(Some(service.clone())));
        *crate::locking::recover(&self.service) = Some(Arc::downgrade(&owner));
        let mut listener = ArtiListener {
            address,
            service: owner,
            runtime: self.runtime.clone(),
            requests: Box::pin(requests),
            circuits: SelectAll::new(),
        };
        // Construct the owner before waiting so cancelled publication drops reachability.
        let mut status = Box::pin(service.status_events());
        while !service.status().state().is_fully_reachable() {
            status.next().await.ok_or(NETWORK)?;
        }
        // Drop the extra Arc: stop must be able to remove the last service owner.
        drop(service);
        listener.ensure_live()?;
        Ok(Box::new(listener))
    }
}
type Requests<T> = Pin<Box<dyn Stream<Item = T> + Send>>;
fn accepts_request(request: &IncomingStreamRequest) -> bool {
    matches!(request, IncomingStreamRequest::Begin(begin) if begin.port() == 443)
}
fn service_is_live(state: tor_hsservice::status::State) -> bool {
    use tor_hsservice::status::State;
    // Reachability is an observation, not ownership. Arti explicitly allows
    // clients during recovery/publication transitions; only terminal states end
    // this service. Explicit Node loss still revokes the entire generation.
    !matches!(state, State::Shutdown | State::Broken)
}
struct ArtiListener<R: Runtime> {
    runtime: R,
    address: Address,
    service: Arc<Service>,
    requests: Requests<RendRequest>,
    circuits: SelectAll<Requests<StreamRequest>>,
}
impl<R: Runtime> ArtiListener<R> {
    fn ensure_live(&mut self) -> Result<(), Error> {
        if crate::locking::recover(&self.service)
            .as_ref()
            .is_some_and(|s| service_is_live(s.status().state()))
        {
            Ok(())
        } else {
            Err(Error::new(
                crate::ErrorKind::Closed,
                "Tor onion service stopped",
            ))
        }
    }
    async fn admit<S, E>(
        &mut self,
        handshake: impl std::future::Future<Output = Result<S, E>>,
    ) -> Result<bool, Error>
    where
        S: Stream<Item = StreamRequest> + Send + 'static,
    {
        // Admission owns both capacity and the upstream handshake deadline.
        // A full queue does not even poll the handshake or allocate its timer.
        if self.circuits.len() >= 32 {
            return Ok(false);
        }
        let requests = self
            .runtime
            .timeout(Duration::from_secs(30), handshake)
            .await
            .map_err(|_| crate::TIMEOUT)?
            .map_err(|_| NETWORK)?;
        self.circuits.push(Box::pin(requests));
        Ok(true)
    }
}
impl<R: Runtime> Drop for ArtiListener<R> {
    fn drop(&mut self) {
        crate::locking::recover(&self.service).take();
    }
}
#[async_trait]
impl<R: Runtime> Listener for ArtiListener<R> {
    fn address(&self) -> &Address {
        &self.address
    }
    async fn accept(&mut self) -> Result<BoxStream, Error> {
        use futures::FutureExt;
        // Application-owned handshakes are sequential and circuit queues bounded.
        // Upstream handle_rend_requests has unbounded concurrency, so is not used.
        for _ in 0..64 {
            self.ensure_live()?;
            let event = {
                let rendezvous = self.requests.next().fuse();
                let incoming = async {
                    if self.circuits.is_empty() {
                        futures::future::pending().await
                    } else {
                        self.circuits.next().await
                    }
                }
                .fuse();
                futures::pin_mut!(rendezvous, incoming);
                futures::select_biased! {
                    request=incoming=>futures::future::Either::Left(request),
                    rend=rendezvous=>futures::future::Either::Right(rend),
                }
            };
            let request = match event {
                futures::future::Either::Left(Some(request)) => request,
                futures::future::Either::Left(None) => continue,
                futures::future::Either::Right(rend) => {
                    let rend = rend.ok_or(Error::new(
                        crate::ErrorKind::Closed,
                        "Tor onion requests closed",
                    ))?;
                    self.admit(rend.accept()).await?;
                    continue;
                }
            };
            if !accepts_request(request.request()) {
                self.runtime
                    .timeout(
                        Duration::from_secs(30),
                        request.reject(End::new_with_reason(EndReason::DONE)),
                    )
                    .await
                    .map_err(|_| crate::TIMEOUT)?
                    .map_err(|_| NETWORK)?;
                continue;
            }
            return Ok(Box::new(
                self.runtime
                    .timeout(
                        Duration::from_secs(30),
                        request.accept(Connected::new_empty()),
                    )
                    .await
                    .map_err(|_| crate::TIMEOUT)?
                    .map_err(|_| NETWORK)?,
            ));
        }
        Err(LIMIT)
    }
}
/// Explicit Tokio clock adapter. Tests can instead inject a deterministic clock.
pub struct TokioClock {
    origin: tokio::time::Instant,
}
impl Default for TokioClock {
    fn default() -> Self {
        Self {
            origin: tokio::time::Instant::now(),
        }
    }
}
impl Clock for TokioClock {
    fn now(&self) -> u64 {
        self.origin
            .elapsed()
            .as_millis()
            .try_into()
            .unwrap_or(u64::MAX)
    }
    fn sleep_until(&self, deadline: u64) -> BoxFuture<'_, ()> {
        Box::pin(tokio::time::sleep_until(
            self.origin + Duration::from_millis(deadline),
        ))
    }
}

#[cfg(test)]
#[path = "../tests/support/arti_state.rs"]
mod state_tests;
