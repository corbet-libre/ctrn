//! The Turbo Tunnel session (reference: `client/lib/snowflake.go` `newSession`):
//! one KCP connection carrying one smux stream, independent of any proxy.
//!
//! Sans-IO: the caller feeds proxy bytes and the time, and sends the packets
//! this returns over whichever proxy is current. Packets produced while no
//! proxy is connected are dropped; KCP retransmits them.

use super::encapsulation::{self, Decoder};
use super::smux;
use kcp::Kcp;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

/// Magic token the server expects first on every proxy connection.
pub(crate) const TOKEN: [u8; 8] = [0x12, 0x93, 0x60, 0x5d, 0x27, 0x81, 0x75, 0xf5];
/// smux keepalive interval (smux default).
pub(crate) const KEEPALIVE_MS: u32 = 10_000;
/// KCP send and receive window (Snowflake `WindowSize`).
const WINDOW: u16 = 65_535;
/// KCP flush interval; Snowflake passes 0, which kcp-go raises to 10 ms.
const INTERVAL_MS: i32 = 10;
/// Without unacknowledged data, wake at least this often.
const IDLE_MS: u32 = 1_000;
/// KCP send queue limit in segments; beyond it writes wait.
const MAX_QUEUED_SEGMENTS: usize = 1_024;
/// Upper bound for one packet; anything longer is not KCP.
const MAX_PACKET: usize = 65_535;
/// Bytes handed to KCP per `send` call, well below its 127-segment limit.
const KCP_SEND_CHUNK: usize = 32 * 1024;

/// KCP's output: collected packets, taken by [`Tunnel::take_packets`].
#[derive(Clone, Default)]
struct Packets(Rc<RefCell<VecDeque<Vec<u8>>>>);

impl std::io::Write for Packets {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0.borrow_mut().push_back(data.to_vec());
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Why input could not be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InputError {
    /// The proxy's byte stream is malformed; replace the proxy.
    Proxy,
    /// The session itself is broken; give up.
    Session,
}

pub(crate) struct Tunnel {
    kcp: Kcp<Packets>,
    packets: Packets,
    stream: smux::Stream,
    decoder: Decoder,
    client_id: [u8; 8],
    last_keepalive: u32,
    scratch: Vec<u8>,
}

impl Tunnel {
    /// `now` is milliseconds on a session-relative clock (it starts near 0,
    /// so KCP's u32 timestamps do not wrap during a session).
    pub(crate) fn new(client_id: [u8; 8], conversation: u32, now: u32) -> Self {
        let packets = Packets::default();
        let mut kcp = Kcp::new_stream(conversation, packets.clone());
        kcp.set_wndsize(WINDOW, WINDOW);
        kcp.set_nodelay(false, INTERVAL_MS, 0, true);
        let _ = kcp.update(now);
        let mut tunnel = Self {
            kcp,
            packets,
            stream: smux::Stream::open(),
            decoder: Decoder::new(MAX_PACKET),
            client_id,
            last_keepalive: now,
            scratch: vec![0; MAX_PACKET],
        };
        tunnel.pump();
        tunnel
    }

    /// Bytes that open every proxy connection: the token, then the client ID.
    pub(crate) fn greeting(&self) -> [u8; 16] {
        let mut greeting = [0; 16];
        greeting[..8].copy_from_slice(&TOKEN);
        greeting[8..].copy_from_slice(&self.client_id);
        greeting
    }

    /// A new proxy carries a new encapsulated byte stream.
    pub(crate) fn new_proxy(&mut self) {
        self.decoder = Decoder::new(MAX_PACKET);
    }

    /// Encapsulated packets for the current proxy.
    pub(crate) fn take_packets(&mut self) -> Vec<Vec<u8>> {
        let packets: Vec<Vec<u8>> = self.packets.0.borrow_mut().drain(..).collect();
        packets
            .iter()
            .filter_map(|packet| encapsulation::encode_data(packet).ok())
            .collect()
    }

    /// Bytes received from the current proxy.
    pub(crate) fn input(&mut self, bytes: &[u8], now: u32) -> Result<(), InputError> {
        self.decoder.push(bytes).map_err(|_| InputError::Proxy)?;
        let _ = self.kcp.update(now);
        while let Some(packet) = self.decoder.pop() {
            // Malformed packets are dropped, as kcp-go does.
            let _ = self.kcp.input(&packet);
        }
        loop {
            match self.kcp.recv(&mut self.scratch) {
                Ok(n) => self
                    .stream
                    .input(&self.scratch[..n])
                    .map_err(|_| InputError::Session)?,
                Err(kcp::Error::RecvQueueEmpty) => break,
                Err(_) => return Err(InputError::Session),
            }
        }
        // Acknowledge at once instead of waiting for the next interval.
        let _ = self.kcp.flush();
        Ok(())
    }

    /// Move smux output into KCP and flush.
    fn pump(&mut self) {
        let output = self.stream.take_output();
        for chunk in output.chunks(KCP_SEND_CHUNK) {
            let _ = self.kcp.send(chunk);
        }
        let _ = self.kcp.flush();
    }

    /// Bytes `write` would accept now.
    pub(crate) fn writable(&self) -> usize {
        if self.kcp.wait_snd() >= MAX_QUEUED_SEGMENTS {
            0
        } else {
            self.stream.writable()
        }
    }

    /// Accept as much of `data` as flow control admits.
    pub(crate) fn write(&mut self, data: &[u8], now: u32) -> usize {
        if self.writable() == 0 {
            return 0;
        }
        let _ = self.kcp.update(now);
        let accepted = self.stream.write(data);
        self.pump();
        accepted
    }

    pub(crate) fn readable(&self) -> usize {
        self.stream.readable()
    }

    pub(crate) fn eof(&self) -> bool {
        self.stream.eof()
    }

    pub(crate) fn read(&mut self, buffer: &mut [u8], now: u32) -> usize {
        let n = self.stream.read(buffer);
        let _ = self.kcp.update(now);
        self.pump();
        n
    }

    /// Half-close our direction.
    pub(crate) fn close(&mut self, now: u32) {
        let _ = self.kcp.update(now);
        self.stream.close();
        self.pump();
    }

    /// Run KCP timers and the keepalive.
    pub(crate) fn tick(&mut self, now: u32) {
        if now.wrapping_sub(self.last_keepalive) >= KEEPALIVE_MS {
            self.last_keepalive = now;
            self.stream.keepalive();
            self.pump();
        }
        let _ = self.kcp.update(now);
    }

    /// Milliseconds until [`Self::tick`] is next needed.
    pub(crate) fn next_tick(&self, now: u32) -> u32 {
        let keepalive = KEEPALIVE_MS.saturating_sub(now.wrapping_sub(self.last_keepalive));
        let kcp = if self.kcp.wait_snd() > 0 {
            self.kcp.check(now)
        } else {
            IDLE_MS
        };
        keepalive.min(kcp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal Snowflake server end, built from the same reference
    /// semantics: strips the greeting, decodes packets, runs KCP and parses
    /// smux frames. It records what the client sent and can answer.
    struct Server {
        kcp: Kcp<Packets>,
        packets: Packets,
        decoder: Decoder,
        greeting: Vec<u8>,
        frames: Vec<u8>,
    }

    impl Server {
        fn new(conversation: u32) -> Self {
            let packets = Packets::default();
            let mut kcp = Kcp::new_stream(conversation, packets.clone());
            kcp.set_wndsize(WINDOW, WINDOW);
            kcp.set_nodelay(false, INTERVAL_MS, 0, true);
            let _ = kcp.update(0);
            Self {
                kcp,
                packets,
                decoder: Decoder::new(MAX_PACKET),
                greeting: Vec::new(),
                frames: Vec::new(),
            }
        }

        fn receive(&mut self, mut bytes: &[u8], now: u32) {
            if self.greeting.len() < 16 {
                let n = (16 - self.greeting.len()).min(bytes.len());
                self.greeting.extend_from_slice(&bytes[..n]);
                bytes = &bytes[n..];
            }
            self.decoder.push(bytes).unwrap();
            let _ = self.kcp.update(now);
            while let Some(packet) = self.decoder.pop() {
                self.kcp.input(&packet).unwrap();
            }
            let mut buffer = vec![0; MAX_PACKET];
            while let Ok(n) = self.kcp.recv(&mut buffer) {
                self.frames.extend_from_slice(&buffer[..n]);
            }
            let _ = self.kcp.flush();
        }

        fn send_frame(&mut self, command: u8, payload: &[u8], now: u32) {
            let mut frame = vec![smux::VERSION, command];
            frame.extend_from_slice(&(payload.len() as u16).to_le_bytes());
            frame.extend_from_slice(&smux::STREAM_ID.to_le_bytes());
            frame.extend_from_slice(payload);
            let _ = self.kcp.update(now);
            self.kcp.send(&frame).unwrap();
            let _ = self.kcp.flush();
        }

        fn take_packets(&mut self) -> Vec<Vec<u8>> {
            let packets: Vec<Vec<u8>> = self.packets.0.borrow_mut().drain(..).collect();
            packets
                .iter()
                .map(|p| encapsulation::encode_data(p).unwrap())
                .collect()
        }

        /// Payload of every PSH frame for the client stream, in order.
        fn payload(&self) -> Vec<u8> {
            let (mut at, mut out) = (0, Vec::new());
            while at + 8 <= self.frames.len() {
                let length = usize::from(u16::from_le_bytes([
                    self.frames[at + 2],
                    self.frames[at + 3],
                ]));
                if self.frames[at + 1] == 2 {
                    out.extend_from_slice(&self.frames[at + 8..at + 8 + length]);
                }
                at += 8 + length;
            }
            out
        }
    }

    fn deliver(packets: Vec<Vec<u8>>) -> Vec<u8> {
        packets.concat()
    }

    #[test]
    fn greeting_is_token_then_client_id() {
        let tunnel = Tunnel::new([1, 2, 3, 4, 5, 6, 7, 8], 42, 0);
        assert_eq!(tunnel.greeting()[..8], TOKEN);
        assert_eq!(tunnel.greeting()[8..], [1, 2, 3, 4, 5, 6, 7, 8]);
    }

    #[test]
    fn roundtrip_through_kcp_and_smux() {
        let mut client = Tunnel::new([9; 8], 7, 0);
        let mut server = Server::new(7);
        let mut wire = client.greeting().to_vec();
        assert_eq!(client.write(b"tor cell bytes", 1), 14);
        wire.extend(deliver(client.take_packets()));
        server.receive(&wire, 2);
        assert_eq!(server.greeting, client.greeting());
        // The SYN for stream 3 arrived first.
        assert_eq!(&server.frames[..8], &[2, 0, 0, 0, 3, 0, 0, 0]);
        assert_eq!(server.payload(), b"tor cell bytes");

        server.send_frame(2, b"reply", 3);
        client.input(&deliver(server.take_packets()), 4).unwrap();
        assert_eq!(client.readable(), 5);
        let mut buffer = [0; 16];
        assert_eq!(client.read(&mut buffer, 5), 5);
        assert_eq!(&buffer[..5], b"reply");
        // The first read announced a window update to the server.
        server.receive(&deliver(client.take_packets()), 6);
        assert!(server.frames.windows(2).any(|w| w == [2, 4]));

        server.send_frame(1, b"", 7);
        client.input(&deliver(server.take_packets()), 8).unwrap();
        assert!(client.eof());
    }

    #[test]
    fn session_survives_lost_packets_and_a_new_proxy() {
        let mut client = Tunnel::new([5; 8], 11, 0);
        let mut server = Server::new(11);
        let data: Vec<u8> = (0..20_000u32).map(|i| i as u8).collect();
        assert_eq!(client.write(&data, 1), data.len());
        // The first proxy dies: every packet so far is lost.
        drop(client.take_packets());
        // A new proxy: fresh greeting, decoder reset, KCP retransmits.
        client.new_proxy();
        let mut wire = client.greeting().to_vec();
        let mut now = 1;
        for _ in 0..50 {
            now += client.next_tick(now).max(1);
            client.tick(now);
            wire.extend(deliver(client.take_packets()));
            server.receive(&wire, now);
            wire.clear();
            client.input(&deliver(server.take_packets()), now).unwrap();
            if server.payload() == data {
                break;
            }
        }
        assert_eq!(server.payload(), data);
    }

    #[test]
    fn keepalive_after_ten_seconds() {
        let mut client = Tunnel::new([1; 8], 3, 0);
        let mut server = Server::new(3);
        // Until the SYN is acknowledged, KCP needs its interval.
        assert!(client.next_tick(0) <= INTERVAL_MS as u32);
        let mut wire = client.greeting().to_vec();
        wire.extend(deliver(client.take_packets()));
        server.receive(&wire, 1);
        client.input(&deliver(server.take_packets()), 2).unwrap();
        // Idle: only the keepalive and the idle bound remain.
        assert_eq!(client.next_tick(2), IDLE_MS);
        assert_eq!(client.next_tick(9_500), 500);
        client.tick(KEEPALIVE_MS);
        server.receive(&deliver(client.take_packets()), KEEPALIVE_MS);
        assert_eq!(
            server.frames,
            [[2u8, 0, 0, 0, 3, 0, 0, 0], [2, 3, 0, 0, 0, 0, 0, 0]].concat()
        );
    }

    #[test]
    fn backpressure_and_errors() {
        let mut client = Tunnel::new([2; 8], 4, 0);
        // The server's initial smux window bounds unacknowledged writes.
        let big = vec![0; 300_000];
        assert_eq!(client.write(&big, 1), 262_144);
        assert_eq!(client.writable(), 0);
        assert_eq!(client.write(b"x", 2), 0);
        // A malformed encapsulation prefix is the proxy's fault.
        assert_eq!(
            client.input(&[0xc0, 0xc0, 0x80, 0x80], 3),
            Err(InputError::Proxy)
        );
        client.new_proxy();
        // A KCP packet carrying a bad smux version breaks the session.
        let mut server = Server::new(4);
        server.kcp.send(&[1, 3, 0, 0, 0, 0, 0, 0]).unwrap();
        let _ = server.kcp.flush();
        assert_eq!(
            client.input(&deliver(server.take_packets()), 4),
            Err(InputError::Session)
        );
    }

    #[test]
    fn close_sends_fin() {
        let mut client = Tunnel::new([3; 8], 6, 0);
        client.close(1);
        let mut server = Server::new(6);
        let mut wire = client.greeting().to_vec();
        wire.extend(deliver(client.take_packets()));
        server.receive(&wire, 1);
        assert!(
            server
                .frames
                .chunks(8)
                .any(|f| f == [2, 1, 0, 0, 3, 0, 0, 0])
        );
        assert_eq!(client.writable(), 0);
    }
}
