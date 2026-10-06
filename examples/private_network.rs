//! Real onion services through the Tor-owned byte and message ports.
use cfry::{
    Role, Session,
    streams::{FramedStream, Limits as FrameLimits},
};
use ctrn::{
    Backend, BoxStream, Clock, Limits, Node, Scope,
    arti::{ArtiNetwork, Directories, Identity, TokioClock},
};
use std::{path::Path, sync::Arc, time::Duration};
use tor_hscrypto::pk::HsIdKeypair;
use tor_llcrypto::pk::ed25519;
use tor_rtcompat::tokio::TokioRustlsRuntime;

struct TestIdentity {
    scope: Scope,
    seed: u8,
}
impl Identity for TestIdentity {
    fn onion_key(&self, scope: &Scope) -> Result<HsIdKeypair, ctrn::Error> {
        if scope != &self.scope {
            return Err(ctrn::Error::new(ctrn::ErrorKind::Protocol, "wrong scope"));
        }
        let pair = ed25519::Keypair::from_bytes(&[self.seed; 32]);
        Ok(HsIdKeypair::from(ed25519::ExpandedKeypair::from(&pair)))
    }
}
struct FrameClock(TokioClock);
impl cfry::streams::Clock for FrameClock {
    fn now(&self) -> u64 {
        self.0.now()
    }
    fn sleep_until(&self, t: u64) -> cfry::BoxFuture<'_, ()> {
        self.0.sleep_until(t)
    }
}
fn create(base: &Path, index: u8, config: &serde_json::Value) -> Arc<Node> {
    let scope = Scope([index; 32]);
    let config = serde_json::from_value(config.clone()).unwrap();
    let net = ArtiNetwork::new(
        TokioRustlsRuntime::current().unwrap(),
        config,
        Directories {
            state: base.join(format!("state-{index}")),
            cache: base.join(format!("cache-{index}")),
        },
        Arc::new(TestIdentity {
            scope: scope.clone(),
            seed: index,
        }),
    )
    .unwrap();
    Arc::new(
        Node::new(
            Arc::new(net),
            Arc::new(TokioClock::default()),
            scope,
            Limits {
                streams: 64,
                bootstrap_ms: 240_000,
                operation_ms: 60_000,
            },
        )
        .unwrap(),
    )
}
fn session(io: BoxStream, role: Role) -> Session {
    let (session, driver) = Session::new(io, role);
    tokio::spawn(driver);
    session
}
fn messages(node: Arc<Node>) -> ctrn::messages::Messages {
    ctrn::messages::Messages::new(
        node,
        Arc::new(|f: ctrn::BoxFuture<'static, ()>| {
            tokio::spawn(f);
        }),
        Arc::new(TokioClock::default()),
        cfry::MessageLimits {
            max_payload: 65536,
            timeout_ms: 30_000,
        },
    )
    .unwrap()
}
async fn network() -> Result<(), Box<dyn std::error::Error>> {
    let config: serde_json::Value =
        serde_json::from_slice(&std::fs::read(std::env::var("TOR_FIXTURE_JSON")?)?)?;
    let state = tempfile::tempdir()?;
    let a = create(state.path(), 1, &config);
    let b = create(state.path(), 2, &config);
    println!("bootstrap started");
    tokio::try_join!(a.start(), b.start())?;
    println!("bootstrap passed");
    // Exercise an actual OS storage failure at upstream service construction.
    // Restore the same state before publication; failed launch is not reachability.
    let service_state = state.path().join("state-1");
    let displaced_state = state.path().join("state-1-displaced");
    std::fs::rename(&service_state, &displaced_state)?;
    std::fs::write(&service_state, b"unavailable directory")?;
    let failed_publication = a.listen().await;
    std::fs::remove_file(&service_state)?;
    std::fs::rename(&displaced_state, &service_state)?;
    assert!(failed_publication.is_err());
    println!("unavailable onion-service storage refused");
    let (la, mut lb) = tokio::try_join!(a.listen(), b.listen())?;
    assert!(la.address() != lb.address());
    println!("independent onion publication passed");
    let clock: Arc<dyn cfry::streams::Clock> = Arc::new(FrameClock(TokioClock::default()));
    let limits = FrameLimits {
        max_frame_bytes: 65536,
        timeout_ms: 30_000,
    };
    let destination = lb.address().clone();
    // Arti dial waits for the receiving service's BEGIN acceptance.
    let dial = async {
        let endpoint = ctrn::OnionEndpoint::from_address(&destination)?;
        let wrong_port = ctrn::OnionEndpoint::parse(endpoint.host(), 444)?.address();
        assert!(a.dial(&wrong_port).await.is_err());
        println!("unsupported onion service port refused");
        a.dial(&destination).await
    };
    let (outbound, inbound) = tokio::try_join!(dial, lb.accept())?;
    let sending = session(outbound, Role::Dialer);
    let receiving = session(inbound, Role::Listener);
    // Yamux opens are driven by I/O, just as with every alternative byte backend.
    let outgoing = sending.open().await?;
    let mut writer = FramedStream::open(outgoing, limits, clock.clone())?;
    let exchange = async {
        let incoming = receiving.accept().await?;
        let mut reader = FramedStream::open(incoming, limits, clock.clone())?;
        for i in 0..128u32 {
            let data = reader.next_frame().await?.ok_or("EOF")?;
            assert!(data == i.to_be_bytes().repeat(256));
            reader.send_frame(&data).await?;
        }
        Ok::<_, Box<dyn std::error::Error>>(reader)
    };
    let send = async {
        for i in 0..128u32 {
            let bytes = i.to_be_bytes().repeat(256);
            writer.send_frame(&bytes).await?;
            assert!(writer.next_frame().await? == Some(bytes));
        }
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    let (_, mut reader) = tokio::try_join!(send, exchange)?;
    println!("128 framed Ferry round trips over real Tor passed");
    a.network_changed();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(30), sending.next_event()).await?,
        Some(cfry::SessionEvent::Closed)
    );
    assert_eq!(sending.next_event().await, None);
    assert!(writer.send_frame(b"after loss").await.is_err());
    assert!(!matches!(reader.next_frame().await, Ok(Some(_))));
    assert!(a.dial(lb.address()).await.is_err());
    println!("loss and no direct fallback passed");
    drop(la);
    a.stop();
    println!("restart bootstrap started");
    a.start().await?;
    println!("restart bootstrap passed");
    let ma = messages(a.clone());
    let mb = messages(b.clone());
    let mut renewed = ma.listen().await?;
    let returning = renewed.address().clone();
    println!("restart message publication passed");
    let receive = async {
        let ctrn::Received::Message(bytes) = renewed.next().await.inspect_err(|error| {
            eprintln!("restart message receive: {error}");
        })?
        else {
            panic!("expected message")
        };
        assert_eq!(bytes, b"restart");
        for i in 0..4u32 {
            let ctrn::Received::Call { payload, reply } =
                renewed.next().await.inspect_err(|error| {
                    eprintln!("restart call receive: {error}");
                })?
            else {
                panic!("expected call")
            };
            assert_eq!(payload, i.to_be_bytes().repeat(256));
            reply.send(&payload).await.inspect_err(|error| {
                eprintln!("restart call reply: {error}");
            })?;
        }
        Ok::<_, ctrn::Error>(())
    };
    let send = async {
        mb.app_message(&returning, b"restart")
            .await
            .inspect_err(|error| {
                eprintln!("restart message send: {error}");
            })?;
        for i in 0..4u32 {
            let bytes = i.to_be_bytes().repeat(256);
            let returned = mb.app_call(&returning, &bytes).await.inspect_err(|error| {
                eprintln!("restart call send: {error}");
            })?;
            assert_eq!(returned, bytes);
        }
        Ok::<_, ctrn::Error>(())
    };
    tokio::try_join!(send, receive)?;
    drop(renewed);
    drop(lb);
    a.stop();
    b.stop();
    println!("restart and reverse direction passed");
    Ok(())
}
#[tokio::main]
async fn main() {
    // Fixture-only failure categories: static phase + kind on stderr, every
    // other target off. The existing stderr contract capture keeps working.
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .without_time()
        .with_env_filter("off,ctrn::arti_init=warn")
        .try_init();
    std::panic::set_hook(Box::new(|info| {
        eprintln!(
            "private Tor assertion failed at fixture line {}",
            info.location().map_or(0, |l| l.line())
        );
    }));
    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("TLS provider");
    match tokio::time::timeout(Duration::from_secs(720), network()).await {
        Ok(Ok(())) => println!("private Tor contract passed"),
        Ok(Err(error)) => {
            if let Some(error) = error.downcast_ref::<ctrn::Error>() {
                eprintln!("private Tor contract: {error}");
            } else {
                eprintln!("private Tor fixture operation failed");
            }
            std::process::exit(1);
        }
        Err(_) => {
            eprintln!("private Tor contract deadline exceeded");
            std::process::exit(1);
        }
    }
}
