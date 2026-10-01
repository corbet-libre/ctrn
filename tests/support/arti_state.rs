//! Actual stopped Arti objects remain closed after interrupted critical sections.
use super::*;
use tor_rtcompat::tokio::TokioRustlsRuntime;
fn poison<T>(mutex: &Mutex<T>) {
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = mutex.lock().unwrap();
            panic!("controlled interrupted critical section");
        }))
        .is_err()
    );
}
struct NoAuthority;
impl Identity for NoAuthority {
    fn onion_key(&self, _: &Scope) -> Result<HsIdKeypair, Error> {
        panic!("stopped Arti cannot acquire authority")
    }
}
#[tokio::test]
async fn poisoned_stopped_state_cannot_reopen_an_onion_listener() {
    let base = tempfile::tempdir().unwrap();
    let runtime = TokioRustlsRuntime::current().unwrap();
    let network = ArtiNetwork::new(
        runtime.clone(),
        Default::default(),
        Directories {
            state: base.path().join("state"),
            cache: base.path().join("cache"),
        },
        Arc::new(NoAuthority),
    )
    .unwrap();
    poison(&network.client);
    poison(&network.scope);
    poison(&network.service);
    assert!(!network.ready());
    assert!(network.client().is_err());
    assert!(network.listen().await.is_err());
    network.stop();
    let service = Arc::new(Mutex::new(None));
    poison(&service);
    let mut listener = ArtiListener {
        runtime,
        address: crate::OnionEndpoint::parse(
            "a4dqobyha4dqobyha4dqobyha4dqobyha4dqobyha4dqobyha4dwc6ad.onion",
            443,
        )
        .unwrap()
        .address(),
        service,
        requests: Box::pin(futures::stream::empty()),
        circuits: SelectAll::new(),
    };
    assert_eq!(listener.address().scheme().as_str(), "tor");
    assert!(matches!(listener.accept().await, Err(e) if e.kind()==crate::ErrorKind::Closed));
    drop(listener);
    assert_eq!(std::fs::read_dir(base.path()).unwrap().count(), 0);
}

#[test]
fn an_onion_listener_never_accepts_dns_lookup_cells() {
    let request =
        IncomingStreamRequest::Resolve(tor_cell::relaycell::msg::Resolve::new("invalid.test"));
    assert!(!accepts_request(&request));
}

#[tokio::test]
async fn full_circuit_queue_refuses_before_polling_and_reuses_closed_slots() {
    use futures::FutureExt;
    let mut listener = ArtiListener {
        runtime: TokioRustlsRuntime::current().unwrap(),
        address: crate::OnionEndpoint::parse(
            "a4dqobyha4dqobyha4dqobyha4dqobyha4dqobyha4dqobyha4dwc6ad.onion",
            443,
        )
        .unwrap()
        .address(),
        service: Arc::new(Mutex::new(None)),
        requests: Box::pin(futures::stream::empty()),
        circuits: SelectAll::new(),
    };
    let (sender, receiver) = futures::channel::oneshot::channel::<Requests<StreamRequest>>();
    drop(sender);
    assert!(
        matches!(listener.admit(receiver).await, Err(error) if error.kind()==crate::ErrorKind::Network)
    );
    assert!(listener.circuits.is_empty());
    // Use the actual runtime timer and an open upstream channel. Tokio advances
    // suspended time; no wall-clock delay or synthetic domain result is needed.
    tokio::time::pause();
    let (_sender, receiver) = futures::channel::oneshot::channel::<Requests<StreamRequest>>();
    assert!(
        matches!(listener.admit(receiver).await, Err(error) if error.kind()==crate::ErrorKind::Timeout)
    );
    assert!(listener.circuits.is_empty());
    let mut senders = Vec::new();
    for _ in 0..32 {
        let (sender, receiver) = futures::channel::mpsc::channel::<StreamRequest>(1);
        assert!(
            listener
                .admit(async { Ok::<_, std::convert::Infallible>(receiver) })
                .await
                .unwrap()
        );
        senders.push(sender);
    }
    let refused = futures::future::poll_fn(
        |_| -> std::task::Poll<Result<Requests<StreamRequest>, Error>> {
            panic!("full admission must not poll the upstream handshake")
        },
    );
    assert!(!listener.admit(refused).await.unwrap());
    drop(senders.pop());
    assert!(listener.circuits.next().now_or_never().is_none());
    assert_eq!(listener.circuits.len(), 31);
    let (sender, receiver) = futures::channel::mpsc::channel::<StreamRequest>(1);
    assert!(
        listener
            .admit(async { Ok::<_, std::convert::Infallible>(receiver) })
            .await
            .unwrap()
    );
    drop(sender);
    drop(senders);
    assert!(listener.circuits.next().await.is_none());
    assert!(listener.circuits.is_empty());
}

#[test]
fn upstream_reachability_transitions_do_not_close_a_live_service() {
    use tor_hsservice::status::State;
    for state in [
        State::Bootstrapping,
        State::DegradedReachable,
        State::DegradedUnreachable,
        State::Running,
        State::Recovering,
    ] {
        assert!(service_is_live(state));
    }
    for state in [State::Shutdown, State::Broken] {
        assert!(!service_is_live(state));
    }
    assert!(!State::Recovering.is_fully_reachable());
    assert!(service_is_live(State::Recovering));
}
