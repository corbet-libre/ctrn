//! Real Arti configuration and stopped-runtime refusals; no Tor bootstrap here.
#![cfg(all(feature = "arti", not(target_arch = "wasm32")))]
use ctrn::{
    Network, Scope,
    arti::{ArtiNetwork, Directories, Identity},
};
use std::{path::PathBuf, sync::Arc};
use tor_rtcompat::tokio::TokioRustlsRuntime;
struct NoAuthority;
impl Identity for NoAuthority {
    fn onion_key(&self, _: &Scope) -> Result<tor_hscrypto::pk::HsIdKeypair, ctrn::Error> {
        panic!("a stopped runtime must not request an onion key")
    }
}
#[tokio::test]
async fn storage_must_be_absolute_separate_and_stopped_runtime_cannot_dial() {
    let base = tempfile::tempdir().unwrap();
    let runtime = TokioRustlsRuntime::current().unwrap();
    for (state, cache) in [
        (PathBuf::from("state"), base.path().join("cache")),
        (base.path().join("state"), PathBuf::from("cache")),
        (base.path().to_owned(), base.path().to_owned()),
    ] {
        assert!(
            matches!(ArtiNetwork::new(runtime.clone(), Default::default(), Directories { state, cache }, Arc::new(NoAuthority)), Err(e) if e.kind()==ctrn::ErrorKind::Limit)
        );
    }
    let network = ArtiNetwork::new(
        runtime,
        Default::default(),
        Directories {
            state: base.path().join("state"),
            cache: base.path().join("cache"),
        },
        Arc::new(NoAuthority),
    )
    .unwrap();
    assert!(!network.ready());
    assert!(network.listen().await.is_err());
    let endpoint = ctrn::OnionEndpoint::parse(
        "a4dqobyha4dqobyha4dqobyha4dqobyha4dqobyha4dqobyha4dwc6ad.onion",
        443,
    )
    .unwrap();
    assert!(network.dial(&endpoint).await.is_err());
    network.stop();
    network.stop();
    assert!(!network.ready());
    assert_eq!(std::fs::read_dir(base.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn unusable_arti_storage_fails_before_bootstrap_or_identity_use() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let base = tempfile::tempdir().unwrap();
    let blocked = base.path().join("not-a-directory");
    std::fs::write(&blocked, []).unwrap();
    let network = ArtiNetwork::new(
        TokioRustlsRuntime::current().unwrap(),
        Default::default(),
        Directories {
            state: blocked.join("state"),
            cache: blocked.join("cache"),
        },
        Arc::new(NoAuthority),
    )
    .unwrap();
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        network.start(&Scope([1; 32])),
    )
    .await
    .unwrap();
    assert_eq!(result.unwrap_err().kind(), ctrn::ErrorKind::Network);
    assert!(!network.ready());
    network.stop();
    assert!(network.listen().await.is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn corrupted_guard_state_refuses_bootstrap_without_requesting_identity() {
    use std::os::unix::fs::PermissionsExt;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let base = tempfile::tempdir().unwrap();
    let state = base.path().join("state");
    let guard_dir = state.join("state");
    std::fs::create_dir_all(&guard_dir).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&guard_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let guard_file = guard_dir.join("guards.json");
    std::fs::write(&guard_file, b"{interrupted guard state").unwrap();
    std::fs::set_permissions(&guard_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let network = ArtiNetwork::new(
        TokioRustlsRuntime::current().unwrap(),
        Default::default(),
        Directories {
            state,
            cache: base.path().join("cache"),
        },
        Arc::new(NoAuthority),
    )
    .unwrap();
    let error = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        network.start(&Scope([1; 32])),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(error.kind(), ctrn::ErrorKind::Network);
    assert_eq!(error.context(), "Tor bootstrap failed");
    assert!(!network.ready());
    network.stop();
}
