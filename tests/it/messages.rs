//! Actual Node/Ferry message vectors over external bounded byte I/O.
//! Real onion privacy and browser gateway qualification are independent CI gates.
use ctrn::{Address, Backend, BoxStream, Clock, Error, ErrorKind, Network, Node, Scope};
use futures::{SinkExt, StreamExt, channel::mpsc, io::AsyncWriteExt, lock::Mutex};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use tokio_util::compat::TokioAsyncReadCompatExt;
struct Time;
impl Clock for Time {
    fn now(&self) -> u64 {
        0
    }
    fn sleep_until(&self, _: u64) -> ctrn::BoxFuture<'_, ()> {
        Box::pin(futures::future::pending())
    }
}
fn spawn(f: ctrn::BoxFuture<'static, ()>) {
    #[cfg(not(target_arch = "wasm32"))]
    {
        tokio::spawn(f);
    }
    #[cfg(target_arch = "wasm32")]
    wasm_bindgen_futures::spawn_local(f);
}
struct Bytes {
    ready: AtomicBool,
    here: Address,
    there: Address,
    incoming: Arc<Mutex<mpsc::Receiver<BoxStream>>>,
    outgoing: mpsc::Sender<BoxStream>,
}
struct Incoming {
    address: Address,
    queue: Arc<Mutex<mpsc::Receiver<BoxStream>>>,
}
#[cfg_attr(not(target_arch = "wasm32"), ctrn::async_trait)]
#[cfg_attr(target_arch="wasm32", ctrn::async_trait(?Send))]
impl ctrn::Listener for Incoming {
    fn address(&self) -> &Address {
        &self.address
    }
    async fn accept(&mut self) -> Result<BoxStream, Error> {
        self.queue
            .lock()
            .await
            .next()
            .await
            .ok_or_else(|| Error::new(ErrorKind::Closed, "external I/O closed"))
    }
}
#[cfg_attr(not(target_arch = "wasm32"), ctrn::async_trait)]
#[cfg_attr(target_arch="wasm32", ctrn::async_trait(?Send))]
impl Network for Bytes {
    async fn start(&self, _: &Scope) -> Result<(), Error> {
        self.ready.store(true, Ordering::SeqCst);
        Ok(())
    }
    fn ready(&self) -> bool {
        self.ready.load(Ordering::SeqCst)
    }
    fn stop(&self) {
        self.ready.store(false, Ordering::SeqCst);
    }
    async fn listen(&self) -> Result<Box<dyn ctrn::Listener>, Error> {
        Ok(Box::new(Incoming {
            address: self.here.clone(),
            queue: self.incoming.clone(),
        }))
    }
    async fn dial(&self, to: &ctrn::OnionEndpoint) -> Result<BoxStream, Error> {
        if to.address() != self.there {
            return Err(Error::new(ErrorKind::Unreachable, "external peer absent"));
        }
        let (a, b) = tokio::io::duplex(64);
        self.outgoing
            .clone()
            .send(Box::new(b.compat()))
            .await
            .map_err(|_| Error::new(ErrorKind::Closed, "external queue closed"))?;
        Ok(Box::new(a.compat()))
    }
}
async fn pair() -> (
    Arc<Node>,
    ctrn::messages::Messages,
    Arc<Node>,
    ctrn::messages::Messages,
) {
    let a = ctrn::OnionEndpoint::parse(
        "a4dqobyha4dqobyha4dqobyha4dqobyha4dqobyha4dqobyha4dwc6ad.onion",
        443,
    )
    .unwrap()
    .address();
    let b = ctrn::OnionEndpoint::parse(
        "baeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaqcaibaecymad.onion",
        443,
    )
    .unwrap()
    .address();
    let (to_a, from_b) = mpsc::channel(2);
    let (to_b, from_a) = mpsc::channel(2);
    let networks = [
        Bytes {
            ready: AtomicBool::new(false),
            here: a.clone(),
            there: b.clone(),
            incoming: Arc::new(Mutex::new(from_b)),
            outgoing: to_b,
        },
        Bytes {
            ready: AtomicBool::new(false),
            here: b,
            there: a,
            incoming: Arc::new(Mutex::new(from_a)),
            outgoing: to_a,
        },
    ];
    let mut nodes = Vec::new();
    for (index, network) in networks.into_iter().enumerate() {
        let clock: Arc<dyn Clock> = Arc::new(Time);
        let node = Arc::new(
            Node::new(
                Arc::new(network),
                clock.clone(),
                Scope([index as u8; 32]),
                ctrn::Limits {
                    streams: 8,
                    bootstrap_ms: 1000,
                    operation_ms: 1000,
                },
            )
            .unwrap(),
        );
        assert!(
            ctrn::messages::Messages::new(
                node.clone(),
                Arc::new(spawn),
                clock.clone(),
                ctrn::MessageLimits {
                    max_payload: 0,
                    timeout_ms: 1000
                }
            )
            .is_err()
        );
        let messages = ctrn::messages::Messages::new(
            node.clone(),
            Arc::new(spawn),
            clock,
            ctrn::MessageLimits {
                max_payload: 1024,
                timeout_ms: 1000,
            },
        )
        .unwrap();
        node.start().await.unwrap();
        nodes.push((node, messages));
    }
    let (b, mb) = nodes.pop().unwrap();
    let (a, ma) = nodes.pop().unwrap();
    (a, ma, b, mb)
}
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
async fn bounds_malformed_peer_and_complete_round_trips() {
    let (a, ma, b, mb) = pair().await;
    let mut listener = mb.listen().await.unwrap();
    let to = listener.address().clone();
    assert_eq!(ma.max_payload(), 1024);
    assert_eq!(
        ma.app_message(&to, &[0; 1025]).await.unwrap_err().kind(),
        ErrorKind::Limit
    );
    assert_eq!(
        ma.app_call(&to, &[0; 1025]).await.unwrap_err().kind(),
        ErrorKind::Limit
    );
    let send = async {
        let mut bad = a.dial(&to).await.unwrap();
        bad.write_all(&[255; 12]).await.unwrap();
        bad.close().await.unwrap();
        drop(bad);
        ma.app_message(&to, b"after malformed").await.unwrap();
        assert_eq!(ma.app_call(&to, &[8; 1024]).await.unwrap(), vec![8; 1024]);
    };
    let receive = async {
        let ctrn::Received::Message(bytes) = listener.next().await.unwrap() else {
            panic!("message")
        };
        assert_eq!(bytes, b"after malformed");
        let ctrn::Received::Call { payload, reply } = listener.next().await.unwrap() else {
            panic!("call")
        };
        assert_eq!(payload, vec![8; 1024]);
        reply.send(&payload).await.unwrap();
    };
    futures::join!(send, receive);
    b.stop();
    assert!(listener.next().await.is_err());
    a.stop();
}
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
async fn loss_revokes_the_original_reply_and_does_not_replay() {
    let (a, ma, b, mb) = pair().await;
    let mut listener = mb.listen().await.unwrap();
    let to = listener.address().clone();
    let send = async {
        assert!(ma.app_call(&to, b"once").await.is_err());
    };
    let receive = async {
        let ctrn::Received::Call { payload, reply } = listener.next().await.unwrap() else {
            panic!("call")
        };
        assert_eq!(payload, b"once");
        b.stop();
        assert_eq!(
            reply.send(b"reply").await.unwrap_err().kind(),
            ErrorKind::Closed
        );
    };
    futures::join!(send, receive);
    a.stop();
}
