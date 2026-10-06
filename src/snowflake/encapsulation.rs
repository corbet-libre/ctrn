//! Snowflake encapsulation (reference: `common/encapsulation`).
//!
//! Every chunk carries a one to three byte length prefix. The top bit of the
//! first byte marks data (1) or padding (0); bit 6 of the first byte and bit 7
//! of each later byte mark that another length byte follows.

use std::collections::VecDeque;

/// Largest length a three-byte prefix encodes.
pub(crate) const MAX_LENGTH: usize = (0x3f << 14) | (0x7f << 7) | 0x7f;

/// A length prefix longer than three bytes, or a chunk longer than [`MAX_LENGTH`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TooLong;

/// Encode one data chunk with the shortest prefix.
pub(crate) fn encode_data(data: &[u8]) -> Result<Vec<u8>, TooLong> {
    let n = data.len();
    let mut out = Vec::with_capacity(n + 3);
    if n <= 0x3f {
        out.push(0x80 | n as u8);
    } else if n >> 7 <= 0x3f {
        out.push(0xc0 | (n >> 7) as u8);
        out.push((n & 0x7f) as u8);
    } else if n <= MAX_LENGTH {
        out.push(0xc0 | (n >> 14) as u8);
        out.push(0x80 | ((n >> 7) & 0x7f) as u8);
        out.push((n & 0x7f) as u8);
    } else {
        return Err(TooLong);
    }
    out.extend_from_slice(data);
    Ok(out)
}

/// Parse a prefix: header length, chunk length, data flag. `None` when more
/// bytes are needed.
fn parse_prefix(bytes: &[u8]) -> Result<Option<(usize, usize, bool)>, TooLong> {
    let Some(&first) = bytes.first() else {
        return Ok(None);
    };
    let data = first & 0x80 != 0;
    let mut more = first & 0x40 != 0;
    let mut length = usize::from(first & 0x3f);
    let mut header = 1;
    while more {
        if header == 3 {
            return Err(TooLong);
        }
        let Some(&next) = bytes.get(header) else {
            return Ok(None);
        };
        more = next & 0x80 != 0;
        length = (length << 7) | usize::from(next & 0x7f);
        header += 1;
    }
    Ok(Some((header, length, data)))
}

/// Streaming decoder: feed bytes as they arrive, take whole data chunks.
///
/// Padding is skipped. Data chunks longer than `max_packet` are skipped like
/// padding, because no KCP packet is that long; a peer therefore cannot make
/// the decoder buffer more than one packet.
pub(crate) struct Decoder {
    buffer: Vec<u8>,
    skip: usize,
    max_packet: usize,
    packets: VecDeque<Vec<u8>>,
}

impl Decoder {
    pub(crate) fn new(max_packet: usize) -> Self {
        Self {
            buffer: Vec::new(),
            skip: 0,
            max_packet,
            packets: VecDeque::new(),
        }
    }

    /// Consume received bytes; complete data chunks become available to [`Self::pop`].
    pub(crate) fn push(&mut self, bytes: &[u8]) -> Result<(), TooLong> {
        let skipped = self.skip.min(bytes.len());
        self.skip -= skipped;
        self.buffer.extend_from_slice(&bytes[skipped..]);
        let mut at = 0;
        while let Some((header, length, data)) = parse_prefix(&self.buffer[at..])? {
            let start = at + header;
            let available = self.buffer.len() - start;
            if data && length <= self.max_packet {
                if available < length {
                    break;
                }
                self.packets
                    .push_back(self.buffer[start..start + length].to_vec());
                at = start + length;
            } else if available >= length {
                at = start + length;
            } else {
                self.skip = length - available;
                at = self.buffer.len();
                break;
            }
        }
        self.buffer.drain(..at);
        Ok(())
    }

    /// The next complete data chunk.
    pub(crate) fn pop(&mut self) -> Option<Vec<u8>> {
        self.packets.pop_front()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One padding chunk with `length` payload bytes, prefix built by hand.
    fn padding(length: usize) -> Vec<u8> {
        let mut out = if length <= 0x3f {
            vec![length as u8]
        } else if length >> 7 <= 0x3f {
            vec![0x40 | (length >> 7) as u8, (length & 0x7f) as u8]
        } else {
            vec![
                0x40 | (length >> 14) as u8,
                0x80 | ((length >> 7) & 0x7f) as u8,
                (length & 0x7f) as u8,
            ]
        };
        out.resize(out.len() + length, b'P');
        out
    }

    fn decode_all(bytes: &[u8], max_packet: usize) -> Result<Vec<Vec<u8>>, TooLong> {
        let mut decoder = Decoder::new(max_packet);
        decoder.push(bytes)?;
        Ok(std::iter::from_fn(|| decoder.pop()).collect())
    }

    #[test]
    fn roundtrip_matches_reference_lengths() {
        // The reference's TestRoundtrip lengths, including every prefix boundary.
        for n in [
            0x00, 0x01, 0x3e, 0x3f, 0x40, 0x41, 0xfe, 0xff, 0x100, 0x101, 0x1ffe, 0x1fff, 0x2000,
            0x2001, 0xfffe, 0xffff, 0x10000, 0x10001, 0xffffe, 0xfffff,
        ] {
            let original: Vec<u8> = (0..n).map(|i| i as u8).collect();
            let encoded = encode_data(&original).unwrap();
            let header = if n <= 0x3f {
                1
            } else if n >> 7 <= 0x3f {
                2
            } else {
                3
            };
            assert_eq!(encoded.len(), n + header, "length {n:#x}");
            assert_eq!(decode_all(&encoded, MAX_LENGTH).unwrap(), vec![original]);
        }
        assert_eq!(encode_data(&vec![0; MAX_LENGTH + 1]), Err(TooLong));
    }

    #[test]
    fn exact_prefix_bytes() {
        assert_eq!(encode_data(b"X").unwrap(), [0x81, b'X']);
        assert_eq!(&encode_data(&[0; 0x40]).unwrap()[..2], [0xc0, 0x40]);
        assert_eq!(&encode_data(&[0; 0x2000]).unwrap()[..3], [0xc0, 0xc0, 0x00]);
        assert_eq!(
            &encode_data(&[0; MAX_LENGTH]).unwrap()[..3],
            [0xff, 0xff, 0x7f]
        );
    }

    #[test]
    fn padding_is_skipped_and_empty_data_kept() {
        // The reference's TestSkipPadding sequence.
        let mut stream = Vec::new();
        stream.extend(padding(10));
        stream.extend(padding(100));
        stream.extend(encode_data(b"").unwrap());
        stream.extend(encode_data(b"").unwrap());
        stream.extend(padding(10));
        stream.extend(encode_data(b"hello").unwrap());
        stream.extend(encode_data(b"").unwrap());
        stream.extend(padding(10));
        stream.extend(encode_data(b"world").unwrap());
        stream.extend(padding(10));
        stream.extend(padding(10));
        let expected: Vec<Vec<u8>> =
            vec![vec![], vec![], b"hello".to_vec(), vec![], b"world".to_vec()];
        assert_eq!(decode_all(&stream, 1500).unwrap(), expected);
        // Byte-by-byte delivery gives the same chunks.
        let mut decoder = Decoder::new(1500);
        for byte in &stream {
            decoder.push(std::slice::from_ref(byte)).unwrap();
        }
        assert_eq!(
            std::iter::from_fn(|| decoder.pop()).collect::<Vec<_>>(),
            expected
        );
    }

    #[test]
    fn non_minimal_prefixes_are_accepted() {
        for encoded in [
            &[0x81, b'X'][..],
            &[0xc0, 0x01, b'X'],
            &[0xc0, 0x80, 0x01, b'X'],
        ] {
            assert_eq!(decode_all(encoded, 10).unwrap(), vec![b"X".to_vec()]);
        }
    }

    #[test]
    fn four_byte_prefixes_are_refused() {
        for prefix in [
            &[0xc0, 0xc0, 0x80, 0x80][..],
            &[0xc0, 0x80, 0x80, 0x80],
            &[0x40, 0x80, 0x80, 0x80],
        ] {
            assert_eq!(decode_all(prefix, 10), Err(TooLong));
        }
        // A maximal three-byte padding prefix is fine.
        let mut stream = vec![0x7f, 0xff, 0x7f];
        stream.resize(3 + MAX_LENGTH, 0);
        stream.extend(encode_data(b"hello").unwrap());
        assert_eq!(decode_all(&stream, 10).unwrap(), vec![b"hello".to_vec()]);
    }

    #[test]
    fn oversized_data_is_skipped_without_buffering() {
        let mut decoder = Decoder::new(4);
        let big = encode_data(&[7; 1000]).unwrap();
        decoder.push(&big[..10]).unwrap();
        assert!(decoder.buffer.is_empty());
        assert_eq!(decoder.skip, 1000 - 8);
        decoder.push(&big[10..500]).unwrap();
        let mut rest = big[500..].to_vec();
        rest.extend(encode_data(b"ok").unwrap());
        decoder.push(&rest).unwrap();
        assert_eq!(decoder.pop(), Some(b"ok".to_vec()));
        assert_eq!(decoder.pop(), None);
        // A complete oversized chunk in one push is dropped too.
        let mut whole = encode_data(&[1; 9]).unwrap();
        whole.extend(encode_data(b"ab").unwrap());
        assert_eq!(decode_all(&whole, 4).unwrap(), vec![b"ab".to_vec()]);
    }

    #[test]
    fn partial_prefix_waits_for_more() {
        let encoded = encode_data(&[3; 0x2000]).unwrap();
        let mut decoder = Decoder::new(MAX_LENGTH);
        decoder.push(&encoded[..1]).unwrap();
        decoder.push(&encoded[1..2]).unwrap();
        assert_eq!(decoder.pop(), None);
        decoder.push(&encoded[2..]).unwrap();
        assert_eq!(decoder.pop(), Some(vec![3; 0x2000]));
    }
}
