//! Onion validation extracted from cmsg's transport boundary.
use crate::Scheme;
use crate::{Address, Error, ErrorKind};
use sha3::{Digest, Sha3_256};
const INVALID: Error = Error::new(ErrorKind::InvalidAddress, "invalid onion endpoint");
/// NodeInfo extension used only by our Tor backend. No upstream allocation is claimed.
pub const TOR3: u32 = u32::from_be_bytes(*b"TOR3");
/// The Tor scheme; contents are interpreted only here.
pub fn scheme() -> Scheme {
    Scheme::new("tor").expect("constant scheme")
}
/// A checksum-validated v3 onion service address. No URLs, IPs, DNS names,
/// alternate routing hints or redirects can be represented by this type.
#[derive(Clone)]
pub struct OnionEndpoint {
    host: String,
    port: u16,
}
impl OnionEndpoint {
    /// Parse an exact lowercase v3 host and nonzero virtual port.
    pub fn parse(host: &str, port: u16) -> Result<Self, Error> {
        if port == 0 || host.len() != 62 || !host.ends_with(".onion") {
            return Err(INVALID);
        }
        let name = &host[..56];
        if name.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(INVALID);
        }
        // The maintained decoder validates the alphabet. Exactly 56 unpadded
        // Base32 characters decode to 35 bytes, including the version byte.
        let bytes = data_encoding::BASE32_NOPAD
            .decode(name.to_ascii_uppercase().as_bytes())
            .map_err(|_| INVALID)?;
        if bytes[34] != 3 {
            return Err(INVALID);
        }
        let mut checksum = Sha3_256::new();
        checksum.update(b".onion checksum");
        checksum.update(&bytes[..32]);
        checksum.update([3]);
        if checksum.finalize()[..2] != bytes[32..34] {
            return Err(INVALID);
        }
        Ok(Self {
            host: host.to_owned(),
            port,
        })
    }

    /// Explicit host access inside the Tor adapter. Debug is redacted.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Virtual onion-service port.
    pub fn port(&self) -> u16 {
        self.port
    }
}

impl OnionEndpoint {
    /// Decode our Tor-only NodeInfo extension after the original PeerInfo signature
    /// has been verified by its owner. Metadata must declare only TOR3; the detail
    /// is exactly the existing opaque endpoint, with no alternate address format.
    /// This validates endpoint semantics, not peer identity or reachability.
    pub fn from_node_info(
        protocol: u32,
        outbound_protocols: &[u32],
        address_types: &[u32],
        detail: &[u8],
    ) -> Result<Self, Error> {
        if protocol != TOR3
            || outbound_protocols != [TOR3]
            || address_types != [TOR3]
            || detail.len() != 65
        {
            return Err(INVALID);
        }
        Self::from_address(&Address::new(scheme(), detail.to_vec())?)
    }

    /// Version 1 opaque address: version byte, big-endian port, exact host bytes.
    pub fn address(&self) -> Address {
        let mut bytes = vec![1];
        bytes.extend_from_slice(&self.port.to_be_bytes());
        bytes.extend_from_slice(self.host.as_bytes());
        Address::new(scheme(), bytes).expect("bounded endpoint")
    }
    /// Validate the entire opaque Mesh endpoint before any network operation.
    pub fn from_address(address: &Address) -> Result<Self, Error> {
        let bytes = address.expect_scheme(&scheme())?;
        if bytes.len() != 65 || bytes[0] != 1 {
            return Err(INVALID);
        }
        let host = std::str::from_utf8(&bytes[3..]).map_err(|_| INVALID)?;
        Self::parse(host, u16::from_be_bytes([bytes[1], bytes[2]]))
    }
}
impl std::fmt::Debug for OnionEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OnionEndpoint([redacted])")
    }
}
