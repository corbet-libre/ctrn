//! Client side of one smux v2 stream (reference: xtaci/smux, configured as
//! the Snowflake client configures it).
//!
//! Frames carry an eight-byte header: version, command, payload length
//! (u16 LE), stream ID (u32 LE). Version 2 adds per-stream flow control:
//! `UPD` frames announce how many bytes the sender has consumed and its
//! window, and a writer keeps `written - peer_consumed` within the peer's window.

use std::collections::VecDeque;

/// smux protocol version Snowflake uses.
pub(crate) const VERSION: u8 = 2;
const SYN: u8 = 0;
const FIN: u8 = 1;
const PSH: u8 = 2;
const NOP: u8 = 3;
const UPD: u8 = 4;
const HEADER: usize = 8;
/// Frame payload limit (smux default `MaxFrameSize`).
pub(crate) const MAX_FRAME: usize = 32_768;
/// The client's first stream: client IDs start at 1 and advance by 2 per stream.
pub(crate) const STREAM_ID: u32 = 3;
/// Our receive window (Snowflake client `StreamSize`).
pub(crate) const RECEIVE_WINDOW: u32 = 1 << 20;
/// The peer's window until its first update.
const INITIAL_PEER_WINDOW: u32 = 262_144;

/// The peer violated the protocol; the session cannot continue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ProtocolError;

pub(crate) struct Stream {
    unparsed: Vec<u8>,
    received: VecDeque<u8>,
    consumed: u32,
    unannounced: u32,
    announced: bool,
    written: u32,
    peer_consumed: u32,
    peer_window: u32,
    fin_received: bool,
    fin_sent: bool,
    output: Vec<u8>,
}

impl Stream {
    /// A new stream; its `SYN` is the first output.
    pub(crate) fn open() -> Self {
        let mut stream = Self {
            unparsed: Vec::new(),
            received: VecDeque::new(),
            consumed: 0,
            unannounced: 0,
            announced: false,
            written: 0,
            peer_consumed: 0,
            peer_window: INITIAL_PEER_WINDOW,
            fin_received: false,
            fin_sent: false,
            output: Vec::new(),
        };
        stream.frame(SYN, STREAM_ID, &[]);
        stream
    }

    fn frame(&mut self, command: u8, stream: u32, payload: &[u8]) {
        let length = u16::try_from(payload.len()).unwrap_or(u16::MAX);
        self.output.extend_from_slice(&[VERSION, command]);
        self.output.extend_from_slice(&length.to_le_bytes());
        self.output.extend_from_slice(&stream.to_le_bytes());
        self.output
            .extend_from_slice(&payload[..usize::from(length)]);
    }

    /// Frames to hand to KCP.
    pub(crate) fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.output)
    }

    /// Bytes the peer's window currently admits.
    pub(crate) fn writable(&self) -> usize {
        if self.fin_sent {
            return 0;
        }
        let in_flight = i64::from(self.written.wrapping_sub(self.peer_consumed) as i32);
        let window = i64::from(self.peer_window);
        (window - in_flight).clamp(0, window) as usize
    }

    /// Queue as much of `data` as the window admits; returns the count.
    pub(crate) fn write(&mut self, data: &[u8]) -> usize {
        let accepted = data.len().min(self.writable());
        for chunk in data[..accepted].chunks(MAX_FRAME) {
            self.frame(PSH, STREAM_ID, chunk);
        }
        self.written = self.written.wrapping_add(accepted as u32);
        accepted
    }

    /// Parse bytes from KCP.
    pub(crate) fn input(&mut self, bytes: &[u8]) -> Result<(), ProtocolError> {
        self.unparsed.extend_from_slice(bytes);
        let mut at = 0;
        while self.unparsed.len() - at >= HEADER {
            let header = &self.unparsed[at..at + HEADER];
            let (version, command) = (header[0], header[1]);
            let length = usize::from(u16::from_le_bytes([header[2], header[3]]));
            let stream = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
            if version != VERSION {
                return Err(ProtocolError);
            }
            if self.unparsed.len() - at - HEADER < length {
                break;
            }
            let payload = at + HEADER..at + HEADER + length;
            match command {
                NOP | SYN | FIN if length != 0 => return Err(ProtocolError),
                // The server never opens streams; a stray SYN is ignored.
                NOP | SYN => {}
                FIN => self.fin_received |= stream == STREAM_ID,
                PSH if stream == STREAM_ID && !self.fin_received => {
                    self.received.extend(&self.unparsed[payload]);
                    // The peer must respect our window.
                    if self.received.len() > (RECEIVE_WINDOW as usize) + MAX_FRAME {
                        return Err(ProtocolError);
                    }
                }
                PSH => {}
                UPD if length != 8 => return Err(ProtocolError),
                UPD if stream == STREAM_ID => {
                    let p = &self.unparsed[payload];
                    self.peer_consumed = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
                    self.peer_window = u32::from_le_bytes([p[4], p[5], p[6], p[7]]);
                }
                UPD => {}
                _ => return Err(ProtocolError),
            }
            at += HEADER + length;
        }
        self.unparsed.drain(..at);
        Ok(())
    }

    /// Received bytes not yet read.
    pub(crate) fn readable(&self) -> usize {
        self.received.len()
    }

    /// The peer closed the stream and every byte was read.
    pub(crate) fn eof(&self) -> bool {
        self.fin_received && self.received.is_empty()
    }

    /// Copy received bytes out; announces consumption like smux does: after
    /// the first read and whenever half the window was consumed since.
    pub(crate) fn read(&mut self, buffer: &mut [u8]) -> usize {
        let n = buffer.len().min(self.received.len());
        for (slot, byte) in buffer.iter_mut().zip(self.received.drain(..n)) {
            *slot = byte;
        }
        if n > 0 {
            self.consumed = self.consumed.wrapping_add(n as u32);
            self.unannounced = self.unannounced.saturating_add(n as u32);
            if !self.announced || self.unannounced >= RECEIVE_WINDOW / 2 {
                self.announced = true;
                self.unannounced = 0;
                let mut update = [0; 8];
                update[..4].copy_from_slice(&self.consumed.to_le_bytes());
                update[4..].copy_from_slice(&RECEIVE_WINDOW.to_le_bytes());
                self.frame(UPD, STREAM_ID, &update);
            }
        }
        n
    }

    /// Session keepalive (smux sends `NOP` on stream 0).
    pub(crate) fn keepalive(&mut self) {
        self.frame(NOP, 0, &[]);
    }

    /// Half-close our direction.
    pub(crate) fn close(&mut self) {
        if !self.fin_sent {
            self.fin_sent = true;
            self.frame(FIN, STREAM_ID, &[]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(command: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![VERSION, command];
        out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        out.extend_from_slice(&stream.to_le_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn update(consumed: u32, window: u32) -> Vec<u8> {
        let mut p = consumed.to_le_bytes().to_vec();
        p.extend_from_slice(&window.to_le_bytes());
        frame(UPD, STREAM_ID, &p)
    }

    #[test]
    fn open_sends_syn_on_stream_three() {
        let mut stream = Stream::open();
        assert_eq!(stream.take_output(), [2, 0, 0, 0, 3, 0, 0, 0]);
        assert!(stream.take_output().is_empty());
    }

    #[test]
    fn writes_are_framed_and_window_limited() {
        let mut stream = Stream::open();
        stream.take_output();
        let data = vec![9; INITIAL_PEER_WINDOW as usize + 10];
        assert_eq!(stream.write(&data), INITIAL_PEER_WINDOW as usize);
        let output = stream.take_output();
        assert_eq!(
            output.len(),
            INITIAL_PEER_WINDOW as usize + 8 * (INITIAL_PEER_WINDOW as usize / MAX_FRAME)
        );
        assert_eq!(&output[..8], &[VERSION, PSH, 0x00, 0x80, 3, 0, 0, 0]);
        assert_eq!(stream.write(b"more"), 0);
        // The peer consumed 100 bytes and keeps its window.
        stream.input(&update(100, INITIAL_PEER_WINDOW)).unwrap();
        assert_eq!(stream.writable(), 100);
        // A larger announced window opens more room.
        stream.input(&update(100, 1 << 20)).unwrap();
        assert_eq!(
            stream.writable(),
            (1 << 20) - INITIAL_PEER_WINDOW as usize + 100
        );
    }

    #[test]
    fn wrapping_counters_and_overclaimed_consumption() {
        let mut stream = Stream::open();
        stream.written = u32::MAX - 5;
        stream.peer_consumed = u32::MAX - 5;
        assert_eq!(stream.write(&[1; 10]), 10);
        assert_eq!(stream.written, 4);
        assert_eq!(stream.writable(), INITIAL_PEER_WINDOW as usize - 10);
        // A peer claiming more than was written cannot widen the window.
        stream.input(&update(1000, 64)).unwrap();
        assert_eq!(stream.writable(), 64);
    }

    #[test]
    fn reads_announce_consumption() {
        let mut stream = Stream::open();
        stream.take_output();
        stream.input(&frame(PSH, STREAM_ID, b"hello")).unwrap();
        let mut buffer = [0; 3];
        assert_eq!(stream.read(&mut buffer), 3);
        assert_eq!(&buffer, b"hel");
        // First read announces.
        assert_eq!(stream.take_output(), update(3, RECEIVE_WINDOW));
        assert_eq!(stream.read(&mut buffer), 2);
        assert!(stream.take_output().is_empty());
        // Half a window later it announces again.
        let chunk = vec![1; MAX_FRAME];
        for _ in 0..(RECEIVE_WINDOW as usize / 2 / MAX_FRAME) {
            stream.input(&frame(PSH, STREAM_ID, &chunk)).unwrap();
        }
        let mut sink = vec![0; RECEIVE_WINDOW as usize];
        assert_eq!(stream.read(&mut sink), RECEIVE_WINDOW as usize / 2);
        assert_eq!(
            stream.take_output(),
            update(5 + RECEIVE_WINDOW / 2, RECEIVE_WINDOW)
        );
    }

    #[test]
    fn split_frames_fin_and_other_streams() {
        let mut stream = Stream::open();
        let mut bytes = frame(NOP, 0, &[]);
        bytes.extend(frame(PSH, 5, b"other"));
        bytes.extend(frame(UPD, 5, &[0; 8]));
        bytes.extend(frame(SYN, 7, &[]));
        bytes.extend(frame(PSH, STREAM_ID, b"abc"));
        bytes.extend(frame(FIN, STREAM_ID, &[]));
        bytes.extend(frame(PSH, STREAM_ID, b"late"));
        for byte in &bytes {
            stream.input(std::slice::from_ref(byte)).unwrap();
        }
        assert_eq!(stream.readable(), 3);
        assert!(!stream.eof());
        let mut buffer = [0; 8];
        assert_eq!(stream.read(&mut buffer), 3);
        assert!(stream.eof());
    }

    #[test]
    fn protocol_violations() {
        for bad in [
            vec![1, NOP, 0, 0, 0, 0, 0, 0],
            frame(NOP, 0, b"x"),
            frame(SYN, 7, b"x"),
            frame(FIN, STREAM_ID, b"x"),
            frame(UPD, STREAM_ID, &[0; 4]),
            frame(9, STREAM_ID, &[]),
        ] {
            assert_eq!(Stream::open().input(&bad), Err(ProtocolError));
        }
        let mut stream = Stream::open();
        let chunk = vec![0; MAX_FRAME];
        let mut result = Ok(());
        for _ in 0..(RECEIVE_WINDOW as usize / MAX_FRAME + 2) {
            result = result.and(stream.input(&frame(PSH, STREAM_ID, &chunk)));
        }
        assert_eq!(result, Err(ProtocolError));
    }

    #[test]
    fn keepalive_and_close() {
        let mut stream = Stream::open();
        stream.take_output();
        stream.keepalive();
        assert_eq!(stream.take_output(), frame(NOP, 0, &[]));
        stream.close();
        stream.close();
        assert_eq!(stream.take_output(), frame(FIN, STREAM_ID, &[]));
        assert_eq!(stream.writable(), 0);
        assert_eq!(stream.write(b"x"), 0);
    }
}
