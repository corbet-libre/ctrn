//! Small native public-Tor probe. Separate from private-network/browser evidence.
use ctrn::{
    Limits, Node, Received, Scope,
    arti::{ArtiNetwork, Directories, Identity, TokioClock},
};
use std::{io::Read, path::Path, sync::Arc, time::Duration};
use tor_hscrypto::pk::HsIdKeypair;
use tor_llcrypto::pk::ed25519;
use tor_rtcompat::tokio::TokioRustlsRuntime;

struct ProbeIdentity([u8; 32]);
impl Identity for ProbeIdentity {
    fn onion_key(&self, scope: &Scope) -> Result<HsIdKeypair, ctrn::Error> {
        if scope.0 != [47; 32] {
            return Err(ctrn::Error::new(ctrn::ErrorKind::Protocol, "probe scope"));
        }
        Ok(HsIdKeypair::from(ed25519::ExpandedKeypair::from(
            &ed25519::Keypair::from_bytes(&self.0),
        )))
    }
}
fn create(base: &Path, index: u8) -> Result<Arc<Node>, Box<dyn std::error::Error>> {
    let mut seed = [0; 32];
    // Linux CI fixture uses the operating system CSPRNG. No key enters an artifact.
    std::fs::File::open("/dev/urandom")?.read_exact(&mut seed)?;
    let network = ArtiNetwork::new(
        TokioRustlsRuntime::current()?,
        Default::default(), // Public authorities/relays; no private network override.
        Directories {
            state: base.join(format!("state-{index}")),
            cache: base.join(format!("cache-{index}")),
        },
        Arc::new(ProbeIdentity(seed)),
    )?;
    Ok(Arc::new(Node::new(
        Arc::new(network),
        Arc::new(TokioClock::default()),
        Scope([47; 32]),
        Limits {
            streams: 8,
            bootstrap_ms: 600_000,
            operation_ms: 60_000,
        },
    )?))
}
fn messages(node: Arc<Node>) -> ctrn::messages::Messages {
    ctrn::messages::Messages::new(
        node,
        Arc::new(|f: ctrn::BoxFuture<'static, ()>| {
            tokio::spawn(f);
        }),
        Arc::new(TokioClock::default()),
        ctrn::MessageLimits {
            max_payload: 4096,
            timeout_ms: 60_000,
        },
    )
    .unwrap()
}
async fn contract() -> Result<(), Box<dyn std::error::Error>> {
    let state = tempfile::tempdir()?;
    let a = create(state.path(), 1)?;
    let b = create(state.path(), 2)?;
    tokio::try_join!(a.start(), b.start())?;
    println!("two independent public Tor clients bootstrapped");
    let ma = messages(a.clone());
    let mb = messages(b.clone());
    let (mut la, mut lb) = tokio::try_join!(ma.listen(), mb.listen())?;
    assert_ne!(la.address(), lb.address());
    println!("two independent public onion services published");
    let address_a = la.address().clone();
    let address_b = lb.address().clone();
    let receive_b = async {
        let Received::Message(payload) = lb.next().await? else {
            panic!("message expected")
        };
        assert_eq!(payload, [1; 17]);
        for size in [0, 31, 4096] {
            let Received::Call { payload, reply } = lb.next().await? else {
                panic!("call expected")
            };
            assert_eq!(payload, vec![2; size]);
            reply.send(&payload).await?;
        }
        Ok::<_, ctrn::Error>(())
    };
    let send_a = async {
        ma.app_message(&address_b, &[1; 17]).await?;
        for size in [0, 31, 4096] {
            assert_eq!(
                ma.app_call(&address_b, &vec![2; size]).await?,
                vec![2; size]
            );
        }
        Ok::<_, ctrn::Error>(())
    };
    tokio::try_join!(receive_b, send_a)?;
    let receive_a = async {
        let Received::Call { payload, reply } = la.next().await? else {
            panic!("reverse call expected")
        };
        assert_eq!(payload, [3; 17]);
        reply.send(&payload).await
    };
    let send_b = async {
        assert_eq!(mb.app_call(&address_a, &[3; 17]).await?, [3; 17]);
        Ok::<_, ctrn::Error>(())
    };
    tokio::try_join!(receive_a, send_b)?;
    a.network_changed();
    assert!(ma.app_message(&address_b, &[4]).await.is_err());
    a.stop();
    b.stop();
    println!("public onion messages/calls/reverse direction and loss refusal passed");
    Ok(())
}
#[tokio::main]
async fn main() {
    std::panic::set_hook(Box::new(|info| {
        eprintln!(
            "public Tor assertion at fixture line {}",
            info.location().map_or(0, |l| l.line())
        );
    }));
    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("TLS provider");
    match tokio::time::timeout(Duration::from_secs(1500), contract()).await {
        Ok(Ok(())) => {
            println!("native public Tor transport probe passed; no browser/DHT/churn claim")
        }
        Ok(Err(error)) => {
            if let Some(error) = error.downcast_ref::<ctrn::Error>() {
                eprintln!("public Tor transport: {error}");
            } else {
                eprintln!("public Tor fixture operation failed");
            }
            std::process::exit(1);
        }
        Err(_) => {
            eprintln!("public Tor probe deadline exceeded");
            std::process::exit(1);
        }
    }
}
