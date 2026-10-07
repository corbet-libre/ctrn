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
    path::{Path, PathBuf},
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

/// Search an error source chain for the pinned storage-permission error.
/// Bounded traversal; returns the first `fs_mistrust::Error` found.
fn mistrust_source<'a>(
    error: &'a (dyn std::error::Error + 'static),
) -> Option<&'a fs_mistrust::Error> {
    let mut current = Some(error);
    for _ in 0..32 {
        let next = current?;
        if let Some(found) = next.downcast_ref::<fs_mistrust::Error>() {
            return Some(found);
        }
        current = next.source();
    }
    None
}

/// Classify a storage-permission error into a bounded diagnostic. Every field
/// is a static label or boolean: never paths, owners, modes, addresses, keys,
/// Display, or Debug text. Bit booleans report refused group/other
/// read/write/execute bits from the checker's refused-bits field (current
/// mode bits are never reported).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StorageDiag {
    /// Fixed refusal category (see `classify_mistrust`).
    category: &'static str,
    /// Structural class of the refused path (see `classify_refused_path`).
    path_class: &'static str,
    /// Refused group/other read/write/execute bits.
    group_read: bool,
    group_write: bool,
    group_exec: bool,
    other_read: bool,
    other_write: bool,
    other_exec: bool,
    /// The refused path is owned by an untrusted user.
    owner_differs: bool,
}

/// Classify a refused path without logging it. Leaf names identify the
/// configured storage roots; otherwise the path is located structurally
/// against the filesystem root, the system temp dir, and this process's
/// scratch root (`$TMPDIR`). Comparison only — the path itself is never
/// emitted.
fn classify_refused_path(path: &Path) -> &'static str {
    classify_against_scratch(path, &std::env::temp_dir())
}

/// The structural classifier, with the scratch root passed in so every class
/// is reachable regardless of the process's `$TMPDIR`.
fn classify_against_scratch(path: &Path, scratch: &Path) -> &'static str {
    if let Some(leaf) = path.file_name().and_then(|name| name.to_str()) {
        if leaf == "state" {
            return "leaf-state";
        }
        if leaf == "cache" {
            return "leaf-cache";
        }
    }
    if path == Path::new("/") {
        return "filesystem-root";
    }
    if path == scratch {
        return "scratch-root";
    }
    if path.starts_with(scratch) {
        return "scratch-descendant";
    }
    if path == Path::new("/tmp") {
        return "system-temp";
    }
    "outside-scratch"
}

/// Classify a storage-permission error. Variant coverage follows the pinned
/// checker: `BadPermission` carries (path, current mode, refused bits) — the
/// refused-bits field is what the checker's own suite pins (`0o777` refused
/// as `0o022`) — and `BadOwner` carries the untrusted uid. I/O-shaped
/// variants map to `mistrust-io` with the available path classified; the
/// non-exhaustive tail maps to `mistrust-other`.
fn classify_mistrust(error: &fs_mistrust::Error) -> StorageDiag {
    for inner in error.errors() {
        match inner {
            fs_mistrust::Error::BadPermission(path, _, bad) => {
                return StorageDiag {
                    category: "mistrust-bad-permission",
                    path_class: classify_refused_path(path),
                    group_read: *bad & 0o040 != 0,
                    group_write: *bad & 0o020 != 0,
                    group_exec: *bad & 0o010 != 0,
                    other_read: *bad & 0o004 != 0,
                    other_write: *bad & 0o002 != 0,
                    other_exec: *bad & 0o001 != 0,
                    owner_differs: false,
                };
            }
            fs_mistrust::Error::BadOwner(path, _) => {
                return StorageDiag {
                    category: "mistrust-bad-owner",
                    path_class: classify_refused_path(path),
                    group_read: false,
                    group_write: false,
                    group_exec: false,
                    other_read: false,
                    other_write: false,
                    other_exec: false,
                    owner_differs: true,
                };
            }
            fs_mistrust::Error::NotFound(path)
            | fs_mistrust::Error::CouldNotInspect(path, _)
            | fs_mistrust::Error::BadType(path) => {
                return StorageDiag {
                    category: "mistrust-io",
                    path_class: classify_refused_path(path),
                    group_read: false,
                    group_write: false,
                    group_exec: false,
                    other_read: false,
                    other_write: false,
                    other_exec: false,
                    owner_differs: false,
                };
            }
            fs_mistrust::Error::Io { filename, .. } => {
                return StorageDiag {
                    category: "mistrust-io",
                    path_class: classify_refused_path(filename),
                    group_read: false,
                    group_write: false,
                    group_exec: false,
                    other_read: false,
                    other_write: false,
                    other_exec: false,
                    owner_differs: false,
                };
            }
            _ => {}
        }
    }
    StorageDiag {
        category: "mistrust-other",
        path_class: "unknown",
        group_read: false,
        group_write: false,
        group_exec: false,
        other_read: false,
        other_write: false,
        other_exec: false,
        owner_differs: false,
    }
}

/// Bounded create-phase diagnostic for a storage refusal. Uses the exact
/// checker error when the failure source chain exposes it; otherwise reports
/// the fixed `mistrust-source-unavailable` category. No filesystem I/O, no
/// product state.
fn diagnose_create_failure(error: &(dyn std::error::Error + 'static)) -> StorageDiag {
    match mistrust_source(error) {
        Some(mistrust) => classify_mistrust(mistrust),
        None => StorageDiag {
            category: "mistrust-source-unavailable",
            path_class: "unknown",
            group_read: false,
            group_write: false,
            group_exec: false,
            other_read: false,
            other_write: false,
            other_exec: false,
            owner_differs: false,
        },
    }
}
#[async_trait]
impl<R: Runtime> Network for ArtiNetwork<R> {
    async fn start(&self, scope: &Scope) -> Result<(), Error> {
        // Node serializes this lifecycle; each restart gets a fresh memory key store.
        // Failure categories are emitted as static tracing fields only (phase +
        // upstream kind); the returned ctrn Error keeps its exact static context.
        let client = TorClient::with_runtime(self.runtime.clone())
            .config(self.config.clone())
            .bootstrap_behavior(BootstrapBehavior::Manual)
            .create_unbootstrapped_async()
            .await
            .map_err(|error| {
                tracing::event!(
                    target: "ctrn::arti_init",
                    tracing::Level::WARN,
                    phase = "create",
                    kind = ?tor_error::HasKind::kind(&error),
                );
                // Bounded storage diagnostic on the same target: static labels
                // and booleans only, never paths or modes. The existing event
                // above is byte-identical.
                let diag = diagnose_create_failure(&error);
                tracing::event!(
                    target: "ctrn::arti_init",
                    tracing::Level::WARN,
                    phase = "create",
                    storage_diag = diag.category,
                    path_class = diag.path_class,
                    diag_group_read = diag.group_read,
                    diag_group_write = diag.group_write,
                    diag_group_exec = diag.group_exec,
                    diag_other_read = diag.other_read,
                    diag_other_write = diag.other_write,
                    diag_other_exec = diag.other_exec,
                    diag_owner_differs = diag.owner_differs,
                );
                Error::new(
                    crate::ErrorKind::Network,
                    "Tor runtime initialization failed",
                )
            })?;
        client.bootstrap().await.map_err(|error| {
            tracing::event!(
                target: "ctrn::arti_init",
                tracing::Level::WARN,
                phase = "bootstrap",
                kind = ?tor_error::HasKind::kind(&error),
            );
            Error::new(crate::ErrorKind::Network, "Tor bootstrap failed")
        })?;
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
    // Upstream handle_rend_requests isolates ClientError to one client.
    // Preserve that boundary with our own finite admission and time bounds.
    async fn client_request<T, E>(
        &mut self,
        request: impl std::future::Future<Output = Result<T, E>>,
    ) -> Option<T> {
        self.runtime
            .timeout(Duration::from_secs(30), request)
            .await
            .ok()?
            .ok()
    }
    async fn admit<S, E>(
        &mut self,
        handshake: impl std::future::Future<Output = Result<S, E>>,
    ) -> bool
    where
        S: Stream<Item = StreamRequest> + Send + 'static,
    {
        // Admission owns both capacity and the upstream handshake deadline.
        // A full queue does not even poll the handshake or allocate its timer.
        if self.circuits.len() >= 32 {
            return false;
        }
        let Some(requests) = self.client_request(handshake).await else {
            return false;
        };
        self.circuits.push(Box::pin(requests));
        true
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
                    self.admit(rend.accept()).await;
                    continue;
                }
            };
            if !accepts_request(request.request()) {
                let _ = self
                    .client_request(request.reject(End::new_with_reason(EndReason::DONE)))
                    .await;
                continue;
            }
            if let Some(stream) = self
                .client_request(request.accept(Connected::new_empty()))
                .await
            {
                return Ok(Box::new(stream));
            }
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

#[cfg(test)]
mod diagnostic_tests {
    use super::*;

    fn permission(path: PathBuf, mode: u32, bad: u32) -> fs_mistrust::Error {
        fs_mistrust::Error::BadPermission(path, mode, bad)
    }

    fn refused() -> StorageDiag {
        StorageDiag {
            category: "mistrust-bad-permission",
            path_class: "scratch-descendant",
            group_read: false,
            group_write: false,
            group_exec: false,
            other_read: true,
            other_write: false,
            other_exec: true,
            owner_differs: false,
        }
    }

    #[test]
    fn refused_bits_classify_to_read_write_execute_booleans() {
        // Other read+exec, no group bits: the 149/31 worker shape.
        let probed = std::env::temp_dir().join("probe-nodes");
        assert_eq!(
            classify_mistrust(&permission(probed, 0o705, 0o005)),
            refused()
        );
        // Read-only group bits still count as group bits, never as writes.
        let mut group_only = refused();
        group_only.path_class = "outside-scratch";
        group_only.group_read = true;
        group_only.other_read = false;
        group_only.other_exec = false;
        assert_eq!(
            classify_mistrust(&permission(
                PathBuf::from("/srv/example/nodes"),
                0o744,
                0o040
            )),
            group_only
        );
    }

    #[test]
    fn refused_paths_classify_to_static_classes() {
        let scratch = std::env::temp_dir();
        assert_eq!(classify_refused_path(&scratch), "scratch-root");
        assert_eq!(
            classify_refused_path(&scratch.join("probe-nodes")),
            "scratch-descendant"
        );
        assert_eq!(classify_refused_path(&scratch.join("state")), "leaf-state");
        assert_eq!(classify_refused_path(&scratch.join("cache")), "leaf-cache");
        assert_eq!(classify_refused_path(Path::new("/")), "filesystem-root");
        assert_eq!(
            classify_refused_path(Path::new("/srv/example/nodes")),
            "outside-scratch"
        );
    }

    #[test]
    fn owner_and_io_variants_classify_without_values() {
        let mut owner = refused();
        owner.category = "mistrust-bad-owner";
        owner.path_class = "outside-scratch";
        owner.other_read = false;
        owner.other_exec = false;
        owner.owner_differs = true;
        assert_eq!(
            classify_mistrust(&fs_mistrust::Error::BadOwner(
                PathBuf::from("/srv/example/nodes"),
                1001
            )),
            owner
        );
        let mut missing = owner;
        missing.category = "mistrust-io";
        missing.owner_differs = false;
        assert_eq!(
            classify_mistrust(&fs_mistrust::Error::NotFound(PathBuf::from(
                "/srv/example/nodes"
            ))),
            missing
        );
    }

    #[test]
    fn multiple_reports_the_first_inner_error() {
        let multiple = fs_mistrust::Error::Multiple(vec![
            Box::new(fs_mistrust::Error::BadOwner(
                PathBuf::from("/srv/example/nodes"),
                1001,
            )),
            Box::new(permission(
                std::env::temp_dir().join("probe-nodes"),
                0o775,
                0o022,
            )),
        ]);
        let mut first = refused();
        first.category = "mistrust-bad-owner";
        first.path_class = "outside-scratch";
        first.other_read = false;
        first.other_exec = false;
        first.owner_differs = true;
        assert_eq!(classify_mistrust(&multiple), first);
    }

    #[test]
    fn every_path_class_is_reachable_with_an_explicit_scratch_root() {
        let scratch = Path::new("/var/example-scratch");
        assert_eq!(
            classify_against_scratch(Path::new("/tmp"), scratch),
            "system-temp"
        );
        assert_eq!(classify_against_scratch(scratch, scratch), "scratch-root");
        assert_eq!(
            classify_against_scratch(&scratch.join("nodes"), scratch),
            "scratch-descendant"
        );
        assert_eq!(
            classify_against_scratch(Path::new("/srv/other"), scratch),
            "outside-scratch"
        );
    }

    #[test]
    fn io_shaped_and_unknown_variants_classify_without_values() {
        let mut io = refused();
        io.category = "mistrust-io";
        io.path_class = "outside-scratch";
        io.other_read = false;
        io.other_exec = false;
        let failed = fs_mistrust::Error::Io {
            filename: PathBuf::from("/srv/example/nodes"),
            action: "reading",
            err: std::sync::Arc::new(std::io::Error::other("redacted")),
        };
        assert_eq!(classify_mistrust(&failed), io);
        let mut other = io;
        other.category = "mistrust-other";
        other.path_class = "unknown";
        assert_eq!(classify_mistrust(&fs_mistrust::Error::StepsExceeded), other);
        assert_eq!(
            classify_mistrust(&fs_mistrust::Error::Multiple(Vec::new())),
            other
        );
    }

    /// An error whose source is another `Wrapped`, `depth` levels down.
    #[derive(Debug)]
    struct Wrapped {
        inner: Option<Box<Wrapped>>,
        leaf: Option<fs_mistrust::Error>,
    }
    impl std::fmt::Display for Wrapped {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("wrapped")
        }
    }
    impl std::error::Error for Wrapped {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            match (&self.inner, &self.leaf) {
                (Some(inner), _) => Some(inner.as_ref()),
                (None, Some(leaf)) => Some(leaf),
                (None, None) => None,
            }
        }
    }
    fn chain(depth: usize, leaf: Option<fs_mistrust::Error>) -> Wrapped {
        let mut error = Wrapped { inner: None, leaf };
        for _ in 0..depth {
            error = Wrapped {
                inner: Some(Box::new(error)),
                leaf: None,
            };
        }
        error
    }

    #[test]
    fn nested_source_chain_exposes_the_checker_error() {
        let owner = || fs_mistrust::Error::BadOwner(PathBuf::from("/srv/example/nodes"), 1001);
        let wrapped = chain(3, Some(owner()));
        assert_eq!(wrapped.to_string(), "wrapped");
        let diag = diagnose_create_failure(&wrapped);
        assert_eq!(diag.category, "mistrust-bad-owner");
        assert!(diag.owner_differs);
        // A checker error deeper than the bounded traversal is not exposed.
        let too_deep = chain(40, Some(owner()));
        assert_eq!(
            diagnose_create_failure(&too_deep).category,
            "mistrust-source-unavailable"
        );
        // A chain that ends without a checker error is not exposed either.
        assert_eq!(
            diagnose_create_failure(&chain(2, None)).category,
            "mistrust-source-unavailable"
        );
    }

    #[test]
    fn unexposed_source_chain_reports_unavailable() {
        let plain = std::io::Error::other("redacted");
        assert_eq!(
            diagnose_create_failure(&plain),
            StorageDiag {
                category: "mistrust-source-unavailable",
                path_class: "unknown",
                group_read: false,
                group_write: false,
                group_exec: false,
                other_read: false,
                other_write: false,
                other_exec: false,
                owner_differs: false,
            }
        );
    }
}
