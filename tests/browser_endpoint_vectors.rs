//! Native and browser-Wasm vectors for the exact opaque 65-byte Tor endpoint.
//!
//! Only the real [`ctrn::OnionEndpoint`] parser runs here: no network, Tor
//! client, key or identity material, and no request to the onion host. The
//! valid synthetic onion host is the existing fixture from
//! `browser/contracts.mjs`, also parsed in `tests/messages.rs`.
wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

use ctrn::{Address, ErrorKind, OnionEndpoint};

/// Existing valid synthetic onion host shared with `browser/contracts.mjs`.
const HOST: &str = "a4dqobyha4dqobyha4dqobyha4dqobyha4dqobyha4dqobyha4dwc6ad.onion";

/// Exact opaque layout: version byte, big-endian port, then the host bytes.
fn canonical(port: u16) -> Vec<u8> {
    let mut bytes = vec![1];
    bytes.extend_from_slice(&port.to_be_bytes());
    bytes.extend_from_slice(HOST.as_bytes());
    bytes
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn positive_control_round_trip_with_exact_bytes() {
    assert_eq!(HOST.len(), 62);
    for port in [1, 443, 65535] {
        let endpoint = OnionEndpoint::parse(HOST, port).unwrap();
        let address = endpoint.address();
        assert_eq!(address.bytes(), canonical(port).as_slice());
        assert_eq!(address.bytes().len(), 65);
        assert_eq!(address.scheme(), &ctrn::scheme());
        let back = OnionEndpoint::from_address(&address).unwrap();
        assert_eq!(back.host(), HOST);
        assert_eq!(back.port(), port);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn truncated_prefixes_are_refused() {
    let full = canonical(443);
    assert_eq!(full.len(), 65);
    // Zero-length bytes never reach the endpoint parser: the constructor refuses.
    assert_eq!(
        Address::new(ctrn::scheme(), Vec::new()).unwrap_err().kind(),
        ErrorKind::InvalidAddress
    );
    for len in 1..full.len() {
        let address = Address::new(ctrn::scheme(), full[..len].to_vec()).unwrap();
        assert_eq!(
            OnionEndpoint::from_address(&address).unwrap_err().kind(),
            ErrorKind::InvalidAddress,
            "truncated prefix of {len} bytes"
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn appended_trailing_bytes_are_refused() {
    let mut once = canonical(443);
    once.push(0x00);
    let mut twice = canonical(443);
    twice.extend_from_slice(&[0x00, 0x01]);
    for bytes in [once, twice] {
        assert!(bytes.len() <= 67);
        let address = Address::new(ctrn::scheme(), bytes).unwrap();
        assert_eq!(
            OnionEndpoint::from_address(&address).unwrap_err().kind(),
            ErrorKind::InvalidAddress
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn wrong_version_and_zero_port_are_refused() {
    for version in [0, 2] {
        let mut bytes = canonical(443);
        bytes[0] = version;
        let address = Address::new(ctrn::scheme(), bytes).unwrap();
        assert_eq!(
            OnionEndpoint::from_address(&address).unwrap_err().kind(),
            ErrorKind::InvalidAddress
        );
    }
    // Port zero is refused both by the host parser and the opaque decoder.
    assert_eq!(
        OnionEndpoint::parse(HOST, 0).unwrap_err().kind(),
        ErrorKind::InvalidAddress
    );
    let mut bytes = canonical(443);
    bytes[1] = 0;
    bytes[2] = 0;
    let address = Address::new(ctrn::scheme(), bytes).unwrap();
    assert_eq!(
        OnionEndpoint::from_address(&address).unwrap_err().kind(),
        ErrorKind::InvalidAddress
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn wrong_scheme_is_unsupported() {
    let other = ctrn::Scheme::new("veilid").unwrap();
    let address = Address::new(other, canonical(443)).unwrap();
    assert_eq!(
        OnionEndpoint::from_address(&address).unwrap_err().kind(),
        ErrorKind::Unsupported
    );
}
