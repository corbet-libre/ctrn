//! Real BrowserNetwork/Node/Ferry over controlled JavaScript byte streams.
//! These are bridge regressions, not evidence of public Tor or Snowflake access.
#![cfg(target_arch = "wasm32")]

use ctrn::{
    Address, Backend, Clock, Error, ErrorKind, Limits, Network, Node, OnionEndpoint, Scope, State,
    browser::BrowserNetwork,
};
use futures::{
    FutureExt,
    io::{AsyncReadExt, AsyncWriteExt},
};
use js_sys::{Function, Uint8Array};
use std::sync::Arc;
use wasm_bindgen::prelude::*;
use wasm_bindgen_test::wasm_bindgen_test;

wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

#[wasm_bindgen(module = "/tests/browser-bridge-support.js")]
extern "C" {
    fn fixture(bytes: &Uint8Array) -> JsValue;
    fn factory(fixture: &JsValue) -> Function;
    #[wasm_bindgen(js_name = restartFactory)]
    fn restart_factory(previous: &JsValue, current: &JsValue) -> Function;
    fn count(fixture: &JsValue, name: &str) -> u32;
    fn hold(fixture: &JsValue, name: &str);
    fn release(fixture: &JsValue, name: &str);
    #[wasm_bindgen(js_name = rejectNext)]
    fn reject_next(fixture: &JsValue, name: &str);
    #[wasm_bindgen(js_name = readValue)]
    fn read_value(fixture: &JsValue, value: &JsValue);
    fn maximum(fixture: &JsValue) -> u32;
    fn written(fixture: &JsValue) -> Uint8Array;
    fn scope(fixture: &JsValue) -> Uint8Array;
    fn snowflake(fixture: &JsValue) -> bool;
    fn signal(fixture: &JsValue) -> bool;
    fn aborted(fixture: &JsValue) -> bool;
    #[wasm_bindgen(js_name = malformedAddress)]
    fn malformed_address(fixture: &JsValue, mode: &str);
    async fn settle();
    fn link(left: &JsValue, right: &JsValue);
}

struct Time;
impl Clock for Time {
    fn now(&self) -> u64 {
        0
    }
    fn sleep_until(&self, _: u64) -> ctrn::BoxFuture<'_, ()> {
        Box::pin(futures::future::pending())
    }
}
fn endpoint() -> OnionEndpoint {
    OnionEndpoint::parse(
        "a4dqobyha4dqobyha4dqobyha4dqobyha4dqobyha4dqobyha4dwc6ad.onion",
        443,
    )
    .unwrap()
}
fn setup() -> (JsValue, Arc<BrowserNetwork>, Arc<Node>) {
    let fixture = fixture(&Uint8Array::from(endpoint().address().bytes()));
    let network = Arc::new(BrowserNetwork::new(factory(&fixture), Scope([17; 32])));
    let node = Arc::new(
        Node::new(
            network.clone(),
            Arc::new(Time),
            Scope([17; 32]),
            Limits {
                streams: 8,
                bootstrap_ms: 1000,
                operation_ms: 1000,
            },
        )
        .unwrap(),
    );
    (fixture, network, node)
}
fn coarse(error: Error) {
    assert_eq!(error.kind(), ErrorKind::Network);
    assert_eq!(error.context(), "Tor unavailable");
    assert!(!format!("{error:?} {error}").contains("fixture-private"));
}

#[wasm_bindgen_test]
async fn scope_is_checked_before_factory_and_original_options_reach_it() {
    let (fixture, network, node) = setup();
    assert_eq!(
        network.start(&Scope([18; 32])).await.unwrap_err().kind(),
        ErrorKind::Closed
    );
    settle().await;
    assert_eq!(count(&fixture, "factory"), 0);
    node.start().await.unwrap();
    assert_eq!(node.health(), State::Ready);
    assert_eq!(count(&fixture, "factory"), 1);
    assert_eq!(scope(&fixture).to_vec(), vec![17; 32]);
    assert!(snowflake(&fixture));
    assert!(signal(&fixture));
    assert!(!aborted(&fixture));
    node.stop();
    node.stop();
    drop(node);
    drop(network);
    assert_eq!(count(&fixture, "stop"), 1);
}

#[wasm_bindgen_test]
async fn cancelled_start_never_invokes_factory_or_disposes_its_late_result_twice() {
    let (fixture, network, node) = setup();
    // Drop after Rust installed its pending operation, before JS invokes it.
    assert!(node.start().now_or_never().is_none());
    settle().await;
    assert_eq!(count(&fixture, "factory"), 0);
    assert_eq!(node.health(), State::Failed);
    drop(node);
    drop(network);
    assert_eq!(count(&fixture, "stop"), 0);

    let (fixture, network, node) = setup();
    hold(&fixture, "factory");
    let mut pending = Box::pin(node.start());
    assert!(futures::poll!(&mut pending).is_pending());
    settle().await;
    assert_eq!(count(&fixture, "factory"), 1);
    assert!(!aborted(&fixture));
    drop(pending);
    assert!(aborted(&fixture));
    assert_eq!(count(&fixture, "abort"), 1);
    release(&fixture, "factory");
    settle().await;
    assert_eq!(count(&fixture, "stop"), 1);
    assert!(!network.ready());
    node.stop();
    drop(node);
    drop(network);
    assert_eq!(count(&fixture, "stop"), 1);
}

#[wasm_bindgen_test]
async fn obsolete_raw_driver_start_cannot_stop_a_newly_started_backend() {
    let address = Uint8Array::from(endpoint().address().bytes());
    let previous = fixture(&address);
    let current = fixture(&address);
    hold(&previous, "factory");
    let namespace = Scope([17; 32]);
    let network = BrowserNetwork::new(restart_factory(&previous, &current), namespace.clone());
    let mut old_start = Box::pin(network.start(&namespace));
    assert!(futures::poll!(&mut old_start).is_pending());
    settle().await;
    assert_eq!(count(&previous, "factory"), 1);
    network.stop();
    assert!(aborted(&previous));
    network.start(&namespace).await.unwrap();
    assert!(network.ready());
    assert_eq!(count(&current, "factory"), 1);
    release(&previous, "factory");
    assert!(old_start.await.is_err());
    assert_eq!(count(&previous, "stop"), 1);
    assert_eq!(count(&current, "stop"), 0);
    assert!(network.ready());
    network.stop();
    drop(network);
    assert_eq!(count(&previous, "stop"), 1);
    assert_eq!(count(&current, "stop"), 1);
}

#[wasm_bindgen_test]
async fn cancelled_dial_and_listen_dispose_resources_that_arrive_late() {
    let (fixture, _, node) = setup();
    node.start().await.unwrap();
    hold(&fixture, "dial");
    let address = endpoint().address();
    let mut pending = Box::pin(node.dial(&address));
    assert!(futures::poll!(&mut pending).is_pending());
    settle().await;
    assert_eq!(count(&fixture, "dial"), 1);
    drop(pending);
    release(&fixture, "dial");
    settle().await;
    assert_eq!(count(&fixture, "streamClose"), 1);
    hold(&fixture, "listen");
    let mut pending = Box::pin(node.listen());
    assert!(futures::poll!(&mut pending).is_pending());
    settle().await;
    assert_eq!(count(&fixture, "listen"), 1);
    drop(pending);
    release(&fixture, "listen");
    settle().await;
    assert_eq!(count(&fixture, "listenerClose"), 1);
    node.stop();
    assert_eq!(count(&fixture, "stop"), 1);
}

#[wasm_bindgen_test]
async fn cancelling_accept_ends_listener_and_drop_does_not_close_it_twice() {
    let (fixture, _, node) = setup();
    node.start().await.unwrap();
    let mut listener = node.listen().await.unwrap();
    hold(&fixture, "accept");
    let mut pending = Box::pin(listener.accept());
    assert!(futures::poll!(&mut pending).is_pending());
    settle().await;
    assert_eq!(count(&fixture, "accept"), 1);
    drop(pending);
    assert_eq!(count(&fixture, "listenerClose"), 1);
    release(&fixture, "accept");
    settle().await;
    drop(listener);
    assert_eq!(count(&fixture, "listenerClose"), 1);
    node.stop();
}

#[wasm_bindgen_test]
async fn node_can_listen_again_after_listener_drop_and_cancelled_accept() {
    let (fixture, _, node) = setup();
    node.start().await.unwrap();
    let first = node.listen().await.unwrap();
    drop(first);
    assert_eq!(count(&fixture, "listenerClose"), 1);
    let mut second = node.listen().await.unwrap();
    hold(&fixture, "accept");
    let mut pending = Box::pin(second.accept());
    assert!(futures::poll!(&mut pending).is_pending());
    settle().await;
    drop(pending);
    release(&fixture, "accept");
    settle().await;
    drop(second);
    assert_eq!(count(&fixture, "listenerClose"), 2);
    let third = node.listen().await.unwrap();
    assert_eq!(count(&fixture, "listen"), 3);
    assert_eq!(third.address(), &endpoint().address());
    drop(third);
    assert_eq!(count(&fixture, "listenerClose"), 3);
    node.stop();
}

#[wasm_bindgen_test]
async fn malformed_listener_and_dial_endpoints_are_refused_before_admission() {
    for mode in ["short", "plain", "scheme", "version", "port", "checksum"] {
        let (fixture, _, node) = setup();
        node.start().await.unwrap();
        malformed_address(&fixture, mode);
        let error = node
            .listen()
            .await
            .err()
            .expect("malformed listener rejected");
        assert!(matches!(
            error.kind(),
            ErrorKind::Network | ErrorKind::InvalidAddress
        ));
        assert_eq!(count(&fixture, "listenerClose"), 1);
        let mut bytes = endpoint().address().bytes().to_vec();
        bytes[0] = 255;
        let invalid = Address::new(ctrn::scheme(), bytes).unwrap();
        assert_eq!(
            node.dial(&invalid).await.err().unwrap().kind(),
            ErrorKind::InvalidAddress
        );
        assert_eq!(count(&fixture, "dial"), 0);
        node.stop();
    }
}

#[wasm_bindgen_test]
async fn read_bounds_and_type_checks_fail_closed_with_coarse_errors() {
    for oversized in [true, false] {
        let (fixture, network, node) = setup();
        node.start().await.unwrap();
        let mut stream = network.dial(&endpoint()).await.unwrap();
        let value = if oversized {
            JsValue::from(Uint8Array::from(&[1; 9][..]))
        } else {
            JsValue::from_str("fixture-private-endpoint-key-payload")
        };
        read_value(&fixture, &value);
        let mut buffer = [0; 8];
        let error = stream.read(&mut buffer).await.unwrap_err();
        assert_eq!(maximum(&fixture), 8);
        assert_eq!(
            error.kind(),
            if oversized {
                std::io::ErrorKind::OutOfMemory
            } else {
                std::io::ErrorKind::NotConnected
            }
        );
        assert!(!format!("{error:?} {error}").contains("fixture-private"));
        assert_eq!(count(&fixture, "streamClose"), 1);
        drop(stream);
        assert_eq!(count(&fixture, "streamClose"), 1);
        node.stop();
    }
}

#[wasm_bindgen_test]
async fn pending_reads_keep_partial_buffers_and_flush_awaits_the_original_write() {
    let (fixture, network, node) = setup();
    node.start().await.unwrap();
    let mut stream = network.dial(&endpoint()).await.unwrap();
    hold(&fixture, "read");
    read_value(&fixture, &Uint8Array::from(&[1, 2, 3, 4, 5, 6][..]).into());
    let mut large = [0; 8];
    assert!(stream.read(&mut large).now_or_never().is_none());
    settle().await;
    assert_eq!(maximum(&fixture), 8);
    release(&fixture, "read");
    let mut small = [0; 2];
    for expected in [[1, 2], [3, 4], [5, 6]] {
        assert_eq!(stream.read(&mut small).await.unwrap(), 2);
        assert_eq!(small, expected);
    }
    assert_eq!(count(&fixture, "read"), 1);
    hold(&fixture, "write");
    assert!(stream.write(b"original bytes").now_or_never().is_none());
    settle().await;
    assert_eq!(count(&fixture, "write"), 1);
    assert!(stream.flush().now_or_never().is_none());
    release(&fixture, "write");
    stream.flush().await.unwrap();
    assert_eq!(written(&fixture).to_vec(), b"original bytes");
    assert_eq!(count(&fixture, "write"), 1);
    let large_write = vec![7; 65_537];
    assert!(stream.write(&large_write).now_or_never().is_none());
    settle().await;
    release(&fixture, "write");
    assert_eq!(stream.write(&large_write).await.unwrap(), 65_536);
    assert_eq!(count(&fixture, "write"), 2);
    assert_eq!(
        &written(&fixture).to_vec()[b"original bytes".len()..],
        &[7; 65_536]
    );
    stream.close().await.unwrap();
    stream.close().await.unwrap();
    drop(stream);
    assert_eq!(count(&fixture, "streamClose"), 1);
    node.stop();
}

#[wasm_bindgen_test]
async fn stop_revokes_pending_reads_and_writes_without_duplicate_close() {
    for operation in ["read", "write"] {
        let (fixture, _, node) = setup();
        node.start().await.unwrap();
        let mut stream = node.dial(&endpoint().address()).await.unwrap();
        hold(&fixture, operation);
        let mut byte = [0; 1];
        if operation == "read" {
            assert!(stream.read(&mut byte).now_or_never().is_none());
        } else {
            assert!(stream.write(b"pending").now_or_never().is_none());
        }
        settle().await;
        assert_eq!(count(&fixture, operation), 1);
        node.stop();
        assert_eq!(count(&fixture, "streamClose"), 1);
        release(&fixture, operation);
        settle().await;
        assert!(stream.read(&mut byte).await.is_err());
        assert!(stream.write(b"after stop").await.is_err());
        drop(stream);
        node.stop();
        assert_eq!(count(&fixture, "streamClose"), 1);
        assert_eq!(count(&fixture, "stop"), 1);
    }
}

#[wasm_bindgen_test]
async fn dependency_rejections_never_export_endpoint_key_or_payload_text() {
    for operation in ["factory", "listen", "dial", "read", "write"] {
        let (fixture, network, node) = setup();
        reject_next(&fixture, operation);
        if operation == "factory" {
            coarse(node.start().await.unwrap_err());
        } else {
            node.start().await.unwrap();
            match operation {
                "listen" => coarse(network.listen().await.err().unwrap()),
                "dial" => coarse(network.dial(&endpoint()).await.err().unwrap()),
                _ => {
                    let mut stream = network.dial(&endpoint()).await.unwrap();
                    let error = if operation == "read" {
                        stream.read(&mut [0; 1]).await.unwrap_err()
                    } else {
                        stream.write(b"opaque payload").await.unwrap_err()
                    };
                    assert_eq!(error.kind(), std::io::ErrorKind::NotConnected);
                    assert!(!format!("{error:?} {error}").contains("fixture-private"));
                    drop(stream);
                    assert_eq!(count(&fixture, "streamClose"), 1);
                }
            }
        }
        node.stop();
    }
}

fn spawn(future: ctrn::BoxFuture<'static, ()>) {
    wasm_bindgen_futures::spawn_local(future);
}
fn messages(node: Arc<Node>) -> ctrn::messages::Messages {
    ctrn::messages::Messages::new(
        node,
        Arc::new(spawn),
        Arc::new(Time),
        ctrn::MessageLimits {
            max_payload: 1024,
            timeout_ms: 1000,
        },
    )
    .unwrap()
}

#[wasm_bindgen_test]
async fn original_node_and_ferry_exchange_messages_and_calls_over_js_duplex_streams() {
    let (left_fixture, _, left) = setup();
    let (right_fixture, _, right) = setup();
    link(&left_fixture, &right_fixture);
    left.start().await.unwrap();
    right.start().await.unwrap();
    let sender = messages(left.clone());
    let receiver = messages(right.clone());
    let mut listener = receiver.listen().await.unwrap();
    let destination = listener.address().clone();
    assert_eq!(
        sender
            .app_message(&destination, &[0; 1025])
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::Limit
    );
    assert_eq!(count(&left_fixture, "dial"), 0);
    let send = async {
        sender
            .app_message(&destination, b"opaque message")
            .await
            .unwrap();
        assert_eq!(
            sender.app_call(&destination, b"opaque call").await.unwrap(),
            b"opaque reply"
        );
    };
    let receive = async {
        let ctrn::Received::Message(payload) = listener.next().await.unwrap() else {
            panic!("expected message");
        };
        assert_eq!(payload, b"opaque message");
        let ctrn::Received::Call { payload, reply } = listener.next().await.unwrap() else {
            panic!("expected call");
        };
        assert_eq!(payload, b"opaque call");
        reply.send(b"opaque reply").await.unwrap();
    };
    futures::join!(send, receive);
    assert_eq!(count(&left_fixture, "dial"), 2);
    assert_eq!(count(&right_fixture, "accept"), 2);
    assert!(count(&left_fixture, "read") > 0);
    assert!(count(&right_fixture, "write") > 0);
    right.stop();
    assert!(listener.next().await.is_err());
    left.stop();
    drop(listener);
    settle().await;
    assert_eq!(count(&left_fixture, "streamClose"), 2);
    assert_eq!(count(&right_fixture, "streamClose"), 2);
    assert_eq!(count(&right_fixture, "listenerClose"), 1);
    assert_eq!(count(&left_fixture, "stop"), 1);
    assert_eq!(count(&right_fixture, "stop"), 1);
}
