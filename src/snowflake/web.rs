//! Browser driver: WebRTC data channels to volunteer proxies, the broker
//! exchange over `fetch`, and the socket TorJS reads and writes.
//!
//! Needs a document context (a window or an iframe): workers have no
//! `RTCPeerConnection`. Nothing here talks to infrastructure of ours: the
//! broker and the STUN servers are the Tor Project's public Snowflake set-up.

use super::broker::{self, BrokerError, NatPolicy};
use super::config::{Config, TOR_PROJECT};
use super::session::{InputError, Tunnel};
use futures::future::{Either, select};
use gloo_timers::future::TimeoutFuture;
use std::cell::RefCell;
use std::future::Future;
use std::pin::{Pin, pin};
use std::rc::{Rc, Weak};
use std::task::{Context, Poll, Waker};
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::{JsFuture, future_to_promise, spawn_local};
use web_sys::{
    MessageEvent, ReferrerPolicy, Request, RequestCache, RequestCredentials, RequestInit,
    RequestMode, Response, RtcConfiguration, RtcDataChannel, RtcDataChannelInit,
    RtcDataChannelState, RtcDataChannelType, RtcIceGatheringState, RtcIceServer, RtcPeerConnection,
    RtcSdpType, RtcSessionDescriptionInit,
};

/// A proxy that delivers nothing for this long is replaced (`SnowflakeTimeout`).
const STALE_MS: f64 = 20_000.0;
/// Data channel opening deadline (`DataChannelTimeout`).
const DATA_CHANNEL_MS: u32 = 10_000;
/// ICE gathering deadline; the offer goes out with what was gathered.
const ICE_GATHERING_MS: u32 = 5_000;
/// One broker request; the broker holds a poll while it looks for a proxy.
const BROKER_MS: u32 = 30_000;
/// Give the session up after this long without any proxy.
const NO_PROXY_MS: f64 = 120_000.0;
/// The first proxy must be found within Arti's channel deadline for browser
/// builds (45 s, `arti-snowflake-timeout.patch`); later Arti has given up.
const CONNECT_MS: f64 = 45_000.0;
/// A socket nobody reads for this long after opening is abandoned (its
/// connect was given up by the caller).
const UNCLAIMED_MS: f64 = 15_000.0;
/// Above this many buffered bytes, packets are dropped and KCP resends later.
const HIGH_WATER: u32 = 4 << 20;
/// Largest chunk one `read` returns.
const READ_CHUNK: usize = 65_536;
/// Largest broker response accepted.
const MAX_RESPONSE: usize = 100_000;
/// Polling step while waiting for ICE gathering or the data channel.
const POLL_MS: u32 = 50;

const INVALID: &str = "ctrn:InvalidConfiguration";
const UNAVAILABLE: &str = "ctrn:Unavailable";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Connecting,
    Open,
    Failed,
    Closed,
}

#[derive(Default)]
struct Wakers {
    reader: Option<Waker>,
    writer: Option<Waker>,
    opener: Option<Waker>,
    driver: Option<Waker>,
}

/// State shared by the driver task, the proxy callbacks and the socket.
struct Shared {
    tunnel: Tunnel,
    origin: f64,
    phase: Phase,
    /// Generation of the current proxy; callbacks of older proxies are ignored.
    proxy: u32,
    inbox: Vec<Vec<u8>>,
    proxy_lost: bool,
    last_received: f64,
    opened_at: f64,
    claimed: bool,
    poked: bool,
    wakers: Wakers,
}

type Session = Rc<RefCell<Shared>>;

impl Shared {
    /// Session-relative milliseconds for KCP.
    fn now(&self) -> u32 {
        (js_sys::Date::now() - self.origin).max(0.0) as u32
    }

    fn poke(&mut self) {
        self.poked = true;
        if let Some(waker) = self.wakers.driver.take() {
            waker.wake();
        }
    }

    fn wake_io(&mut self) {
        let finished = matches!(self.phase, Phase::Failed | Phase::Closed);
        if (finished || self.tunnel.readable() > 0 || self.tunnel.eof())
            && let Some(waker) = self.wakers.reader.take()
        {
            waker.wake();
        }
        if (finished || self.tunnel.writable() > 0)
            && let Some(waker) = self.wakers.writer.take()
        {
            waker.wake();
        }
        if (finished || self.phase == Phase::Open)
            && let Some(waker) = self.wakers.opener.take()
        {
            waker.wake();
        }
    }

    fn finish(&mut self, phase: Phase) {
        if self.phase != Phase::Closed {
            self.phase = phase;
        }
        self.poke();
        self.wake_io();
    }
}

fn random<const N: usize>() -> Option<[u8; N]> {
    let mut bytes = [0; N];
    web_sys::window()?
        .crypto()
        .ok()?
        .get_random_values_with_u8_array(&mut bytes)
        .ok()?;
    Some(bytes)
}

/// One WebRTC connection to a volunteer proxy; closed when dropped.
struct Proxy {
    connection: RtcPeerConnection,
    channel: RtcDataChannel,
    handlers: Vec<Closure<dyn FnMut(JsValue)>>,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.channel.set_onmessage(None);
        self.channel.set_onclose(None);
        self.channel.set_onerror(None);
        self.channel.close();
        self.connection.close();
    }
}

impl Proxy {
    fn listen(&mut self, session: Weak<RefCell<Shared>>, generation: u32) {
        let on_message = {
            let session = session.clone();
            Closure::<dyn FnMut(JsValue)>::new(move |event: JsValue| {
                let Some(session) = session.upgrade() else {
                    return;
                };
                let Some(data) = event.dyn_ref::<MessageEvent>().map(MessageEvent::data) else {
                    return;
                };
                let Ok(buffer) = data.dyn_into::<js_sys::ArrayBuffer>() else {
                    return;
                };
                let mut shared = session.borrow_mut();
                if shared.proxy == generation {
                    shared.inbox.push(js_sys::Uint8Array::new(&buffer).to_vec());
                    shared.last_received = js_sys::Date::now();
                    shared.poke();
                }
            })
        };
        let on_lost = Closure::<dyn FnMut(JsValue)>::new(move |_event: JsValue| {
            let Some(session) = session.upgrade() else {
                return;
            };
            let mut shared = session.borrow_mut();
            if shared.proxy == generation {
                shared.proxy_lost = true;
                shared.poke();
            }
        });
        self.channel
            .set_onmessage(Some(on_message.as_ref().unchecked_ref()));
        self.channel
            .set_onclose(Some(on_lost.as_ref().unchecked_ref()));
        self.channel
            .set_onerror(Some(on_lost.as_ref().unchecked_ref()));
        self.handlers.push(on_message);
        self.handlers.push(on_lost);
    }
}

async fn sleep(ms: u32) {
    TimeoutFuture::new(ms).await;
}

/// Run `future` with a deadline.
async fn deadline<T>(ms: u32, future: impl Future<Output = Option<T>>) -> Option<T> {
    match select(pin!(future), pin!(sleep(ms))).await {
        Either::Left((result, _)) => result,
        Either::Right(_) => None,
    }
}

/// Poll `ready` until it holds or `ms` passes.
async fn wait_until(ms: u32, ready: impl Fn() -> bool) -> bool {
    let mut waited = 0;
    while !ready() {
        if waited >= ms {
            return false;
        }
        sleep(POLL_MS).await;
        waited += POLL_MS;
    }
    true
}

/// POST a poll request; no cookies, no referrer, no cache.
async fn post(url: &str, body: &str) -> Option<String> {
    let window = web_sys::window()?;
    let init = RequestInit::new();
    init.set_method("POST");
    init.set_body(&JsValue::from_str(body));
    init.set_mode(RequestMode::Cors);
    init.set_credentials(RequestCredentials::Omit);
    init.set_referrer_policy(ReferrerPolicy::NoReferrer);
    init.set_cache(RequestCache::NoStore);
    let request = Request::new_with_str_and_init(url, &init).ok()?;
    deadline(BROKER_MS, async move {
        let response: Response = JsFuture::from(window.fetch_with_request(&request))
            .await
            .ok()?
            .dyn_into()
            .ok()?;
        if !response.ok() {
            return None;
        }
        let text = JsFuture::from(response.text().ok()?)
            .await
            .ok()?
            .as_string()?;
        (text.len() <= MAX_RESPONSE).then_some(text)
    })
    .await
}

/// Exchange the offer for an answer, failing over between brokers. A
/// broker that answers "no proxy" ends the attempt; the caller retries later.
async fn exchange(config: &Config, request: &str, first: &mut usize) -> Option<String> {
    let count = config.brokers.len();
    for step in 0..count {
        let index = (*first + step) % count;
        let Some(response) = post(
            &format!("{}{}", config.brokers[index], broker::CLIENT_PATH),
            request,
        )
        .await
        else {
            continue;
        };
        match broker::answer(&response) {
            Ok(answer) => {
                *first = index;
                return Some(answer);
            }
            Err(BrokerError::Rejected(_)) => return None,
            Err(BrokerError::Malformed) => continue,
        }
    }
    None
}

/// Obtain a proxy: offer, broker exchange, answer, open data channel.
async fn dial(
    config: &Config,
    fingerprint: &str,
    nat: &mut NatPolicy,
    broker_index: &mut usize,
    session: Weak<RefCell<Shared>>,
    generation: u32,
) -> Option<Proxy> {
    let servers = js_sys::Array::new();
    for url in &config.ice {
        let server = RtcIceServer::new();
        server.set_urls(&JsValue::from_str(url));
        servers.push(&server);
    }
    let rtc = RtcConfiguration::new();
    rtc.set_ice_servers(&servers);
    let connection = RtcPeerConnection::new_with_configuration(&rtc).ok()?;
    let init = RtcDataChannelInit::new();
    init.set_ordered(true);
    let channel = connection.create_data_channel_with_data_channel_dict("snowflake", &init);
    channel.set_binary_type(RtcDataChannelType::Arraybuffer);
    // From here on, dropping `proxy` closes the connection on every exit path.
    let mut proxy = Proxy {
        connection,
        channel,
        handlers: Vec::new(),
    };
    proxy.listen(session, generation);

    let offer = JsFuture::from(proxy.connection.create_offer()).await.ok()?;
    let sdp = js_sys::Reflect::get(&offer, &JsValue::from_str("sdp"))
        .ok()?
        .as_string()?;
    let local = RtcSessionDescriptionInit::new(RtcSdpType::Offer);
    local.set_sdp(&sdp);
    JsFuture::from(proxy.connection.set_local_description(&local))
        .await
        .ok()?;
    wait_until(ICE_GATHERING_MS, || {
        proxy.connection.ice_gathering_state() == RtcIceGatheringState::Complete
    })
    .await;
    let gathered = proxy.connection.local_description()?.sdp();

    let nat_sent = nat.to_send();
    let request = broker::poll_request(
        &broker::strip_local_addresses(&gathered),
        nat_sent,
        fingerprint,
    );
    let answer = exchange(config, &request, broker_index).await?;
    let remote = RtcSessionDescriptionInit::new(RtcSdpType::Answer);
    remote.set_sdp(&answer);
    JsFuture::from(proxy.connection.set_remote_description(&remote))
        .await
        .ok()?;
    if !wait_until(DATA_CHANNEL_MS, || {
        proxy.channel.ready_state() == RtcDataChannelState::Open
    })
    .await
    {
        nat.failure(nat_sent);
        return None;
    }
    Some(proxy)
}

/// Resolves when something happened that the driver must look at.
struct Poke(Session);

impl Future for Poke {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut shared = self.0.borrow_mut();
        if shared.poked {
            shared.poked = false;
            Poll::Ready(())
        } else {
            shared.wakers.driver = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

/// The session's life: keep a proxy, move bytes, run timers.
async fn drive(session: Session, config: Rc<Config>, fingerprint: String) {
    let weak = Rc::downgrade(&session);
    let mut nat = NatPolicy::default();
    let mut broker_index = 0;
    let mut proxy: Option<Proxy> = None;
    let mut lost_at = js_sys::Date::now();
    let mut failures = 0u32;
    loop {
        let phase = session.borrow().phase;
        if phase == Phase::Failed || (phase == Phase::Closed && proxy.is_none()) {
            break;
        }
        if proxy.is_none() {
            let limit = if phase == Phase::Connecting {
                CONNECT_MS
            } else {
                NO_PROXY_MS
            };
            if js_sys::Date::now() - lost_at > limit {
                session.borrow_mut().finish(Phase::Failed);
                break;
            }
            let generation = {
                let mut shared = session.borrow_mut();
                shared.proxy = shared.proxy.wrapping_add(1);
                shared.proxy
            };
            let Some(fresh) = dial(
                &config,
                &fingerprint,
                &mut nat,
                &mut broker_index,
                weak.clone(),
                generation,
            )
            .await
            else {
                failures += 1;
                sleep(1_000 * failures.min(10)).await;
                continue;
            };
            let greeting = {
                let mut shared = session.borrow_mut();
                if shared.phase == Phase::Closed {
                    break;
                }
                shared.inbox.clear();
                shared.proxy_lost = false;
                shared.last_received = js_sys::Date::now();
                shared.tunnel.new_proxy();
                if shared.phase == Phase::Connecting {
                    shared.phase = Phase::Open;
                    shared.opened_at = js_sys::Date::now();
                }
                shared.wake_io();
                shared.tunnel.greeting()
            };
            if fresh.channel.send_with_u8_array(&greeting).is_err() {
                lost_at = js_sys::Date::now();
                continue;
            }
            failures = 0;
            proxy = Some(fresh);
        }

        // Feed proxy input, run timers, collect packets for the proxy.
        let (packets, mut lost, delay, closing) = {
            let mut shared = session.borrow_mut();
            let now = shared.now();
            let wall = js_sys::Date::now();
            let mut lost = shared.proxy_lost || wall - shared.last_received > STALE_MS;
            for bytes in std::mem::take(&mut shared.inbox) {
                match shared.tunnel.input(&bytes, now) {
                    Ok(()) => {}
                    Err(InputError::Proxy) => {
                        lost = true;
                        break;
                    }
                    Err(InputError::Session) => {
                        shared.finish(Phase::Failed);
                        break;
                    }
                }
            }
            if shared.phase == Phase::Open
                && !shared.claimed
                && wall - shared.opened_at > UNCLAIMED_MS
            {
                shared.tunnel.close(now);
                shared.finish(Phase::Closed);
            }
            shared.tunnel.tick(now);
            let packets = shared.tunnel.take_packets();
            shared.wake_io();
            let stale_in = (STALE_MS - (wall - shared.last_received)).max(0.0) as u32;
            let delay = shared.tunnel.next_tick(now).min(stale_in).max(1);
            (packets, lost, delay, shared.phase)
        };
        if closing == Phase::Failed {
            break;
        }
        if let Some(current) = &proxy {
            for packet in &packets {
                if current.channel.buffered_amount() > HIGH_WATER {
                    break;
                }
                if current.channel.send_with_u8_array(packet).is_err() {
                    lost = true;
                    break;
                }
            }
        }
        if closing == Phase::Closed {
            break;
        }
        if lost {
            proxy = None;
            lost_at = js_sys::Date::now();
            continue;
        }
        select(Poke(session.clone()), pin!(sleep(delay))).await;
    }
    drop(proxy);
    let mut shared = session.borrow_mut();
    let phase = if shared.phase == Phase::Closed {
        Phase::Closed
    } else {
        Phase::Failed
    };
    shared.finish(phase);
}

/// Snowflake entry into Tor for TorJS: `connect` opens a byte stream to a
/// configured bridge through a volunteer proxy. Any other address is refused,
/// so nothing but the configured bridges is ever contacted.
#[wasm_bindgen(js_name = SnowflakeTransport)]
pub struct SnowflakeTransport {
    config: Rc<Config>,
    sessions: RefCell<Vec<Weak<RefCell<Shared>>>>,
}

#[wasm_bindgen(js_class = SnowflakeTransport)]
impl SnowflakeTransport {
    /// `config` is JSON: `{"brokers": ["https://…/"], "ice": ["stun:…"],
    /// "bridges": [{"address": "192.0.2.3:80", "fingerprint": "…"}]}`.
    #[wasm_bindgen(constructor)]
    pub fn new(config: &str) -> Result<SnowflakeTransport, JsValue> {
        let config = Config::parse(config).ok_or_else(|| JsValue::from_str(INVALID))?;
        Ok(Self {
            config: Rc::new(config),
            sessions: RefCell::new(Vec::new()),
        })
    }

    /// The Tor Project's public Snowflake set-up, as Tor Browser ships it.
    #[wasm_bindgen(js_name = torProject)]
    pub fn tor_project() -> Result<SnowflakeTransport, JsValue> {
        Self::new(TOR_PROJECT)
    }

    /// Bridge lines for TorJS (`"address FINGERPRINT"`).
    #[wasm_bindgen(js_name = bridgeLines)]
    pub fn bridge_lines(&self) -> Vec<String> {
        self.config.bridge_lines()
    }

    /// Open a session to the bridge at `address`; resolves to a
    /// [`SnowflakeSocket`] once a proxy carries it, rejects when none could be found.
    pub fn connect(&self, address: &str) -> js_sys::Promise {
        let Some(fingerprint) = self.config.fingerprint(address).map(str::to_owned) else {
            return js_sys::Promise::reject(&JsValue::from_str(UNAVAILABLE));
        };
        let (Some(client_id), Some(conversation)) = (random::<8>(), random::<4>()) else {
            return js_sys::Promise::reject(&JsValue::from_str(UNAVAILABLE));
        };
        let session = Rc::new(RefCell::new(Shared {
            tunnel: Tunnel::new(client_id, u32::from_le_bytes(conversation), 0),
            origin: js_sys::Date::now(),
            phase: Phase::Connecting,
            proxy: 0,
            inbox: Vec::new(),
            proxy_lost: false,
            last_received: 0.0,
            opened_at: 0.0,
            claimed: false,
            poked: false,
            wakers: Wakers::default(),
        }));
        let mut sessions = self.sessions.borrow_mut();
        sessions.retain(|weak| weak.strong_count() > 0);
        sessions.push(Rc::downgrade(&session));
        spawn_local(drive(session.clone(), self.config.clone(), fingerprint));
        future_to_promise(async move {
            Opened(session.clone()).await?;
            Ok(SnowflakeSocket { session }.into())
        })
    }

    /// Close every session of this transport.
    pub fn close(&self) {
        for session in self
            .sessions
            .borrow_mut()
            .drain(..)
            .filter_map(|weak| weak.upgrade())
        {
            let mut shared = session.borrow_mut();
            let now = shared.now();
            shared.tunnel.close(now);
            shared.finish(Phase::Closed);
        }
    }
}

struct Opened(Session);

impl Future for Opened {
    type Output = Result<(), JsValue>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut shared = self.0.borrow_mut();
        match shared.phase {
            Phase::Open => Poll::Ready(Ok(())),
            Phase::Failed | Phase::Closed => Poll::Ready(Err(JsValue::from_str(UNAVAILABLE))),
            Phase::Connecting => {
                shared.wakers.opener = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

/// One byte stream to a bridge. Reads and writes are each used by one
/// caller at a time (a ReadableStream pull and a WritableStream sink).
#[wasm_bindgen(js_name = SnowflakeSocket)]
pub struct SnowflakeSocket {
    session: Session,
}

#[wasm_bindgen(js_class = SnowflakeSocket)]
impl SnowflakeSocket {
    /// Resolves to the next bytes, or `null` at the end of the stream.
    pub fn read(&self) -> js_sys::Promise {
        self.session.borrow_mut().claimed = true;
        let session = self.session.clone();
        future_to_promise(async move {
            match (Read(session)).await? {
                Some(bytes) => Ok(js_sys::Uint8Array::from(bytes.as_slice()).into()),
                None => Ok(JsValue::NULL),
            }
        })
    }

    /// Resolves once every byte was accepted by flow control.
    pub fn write(&self, data: &[u8]) -> js_sys::Promise {
        let session = self.session.clone();
        let data = data.to_vec();
        future_to_promise(async move {
            Write {
                session,
                data,
                written: 0,
            }
            .await?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// Close the stream and release the proxy.
    pub fn close(&self) {
        let mut shared = self.session.borrow_mut();
        if !matches!(shared.phase, Phase::Closed | Phase::Failed) {
            let now = shared.now();
            shared.tunnel.close(now);
            shared.finish(Phase::Closed);
        }
    }
}

struct Read(Session);

impl Future for Read {
    type Output = Result<Option<Vec<u8>>, JsValue>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut shared = self.0.borrow_mut();
        if shared.tunnel.readable() > 0 {
            let mut bytes = vec![0; shared.tunnel.readable().min(READ_CHUNK)];
            let now = shared.now();
            let n = shared.tunnel.read(&mut bytes, now);
            bytes.truncate(n);
            shared.poke();
            return Poll::Ready(Ok(Some(bytes)));
        }
        if shared.tunnel.eof() {
            return Poll::Ready(Ok(None));
        }
        if matches!(shared.phase, Phase::Failed | Phase::Closed) {
            return Poll::Ready(Err(JsValue::from_str(UNAVAILABLE)));
        }
        shared.wakers.reader = Some(cx.waker().clone());
        Poll::Pending
    }
}

struct Write {
    session: Session,
    data: Vec<u8>,
    written: usize,
}

impl Future for Write {
    type Output = Result<(), JsValue>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut shared = this.session.borrow_mut();
        if matches!(shared.phase, Phase::Failed | Phase::Closed) {
            return Poll::Ready(Err(JsValue::from_str(UNAVAILABLE)));
        }
        let now = shared.now();
        let accepted = shared.tunnel.write(&this.data[this.written..], now);
        if accepted > 0 {
            this.written += accepted;
            shared.poke();
        }
        if this.written == this.data.len() {
            return Poll::Ready(Ok(()));
        }
        shared.wakers.writer = Some(cx.waker().clone());
        Poll::Pending
    }
}
