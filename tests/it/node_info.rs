//! TOR3 metadata and opaque endpoint vectors through the maintained onion parser.
//! PeerInfo signature authentication remains the caller's responsibility.
#![cfg(not(target_arch = "wasm32"))]

use ctrn::{Address, ErrorKind, OnionEndpoint, TOR3, scheme};

const HOST: &str = "a4dqobyha4dqobyha4dqobyha4dqobyha4dqobyha4dqobyha4dwc6ad.onion";

fn detail() -> Vec<u8> {
    OnionEndpoint::parse(HOST, 443)
        .unwrap()
        .address()
        .bytes()
        .to_vec()
}

fn refused(detail: &[u8]) {
    assert_eq!(
        OnionEndpoint::from_node_info(TOR3, &[TOR3], &[TOR3], detail)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidAddress
    );
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn original_opaque_endpoint_and_virtual_ports_are_preserved() {
    assert_eq!(TOR3, 0x544f_5233);
    for port in [1, 443, 0x1234, u16::MAX] {
        let original = OnionEndpoint::parse(HOST, port).unwrap().address();
        assert_eq!(original.bytes().len(), 65);
        assert_eq!(&original.bytes()[..3], &[1, (port >> 8) as u8, port as u8]);
        let parsed =
            OnionEndpoint::from_node_info(TOR3, &[TOR3], &[TOR3], original.bytes()).unwrap();
        assert_eq!(parsed.host(), HOST);
        assert_eq!(parsed.port(), port);
        assert_eq!(parsed.address(), original);
        assert_eq!(parsed.address().scheme(), &scheme());
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn protocol_code_must_be_exact_tor3() {
    let detail = detail();
    for protocol in [0, u32::MAX, TOR3 ^ 1, TOR3.swap_bytes()] {
        assert_eq!(
            OnionEndpoint::from_node_info(protocol, &[TOR3], &[TOR3], &detail)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidAddress
        );
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn outbound_protocols_must_declare_only_one_tor3() {
    let detail = detail();
    let declarations: &[&[u32]] = &[
        &[],
        &[0],
        &[TOR3 ^ 1],
        &[TOR3, 0],
        &[0, TOR3],
        &[TOR3, TOR3],
    ];
    for outbound in declarations {
        assert_eq!(
            OnionEndpoint::from_node_info(TOR3, outbound, &[TOR3], &detail)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidAddress
        );
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn address_types_must_declare_only_one_tor3() {
    let detail = detail();
    let declarations: &[&[u32]] = &[
        &[],
        &[0],
        &[TOR3 ^ 1],
        &[TOR3, 0],
        &[0, TOR3],
        &[TOR3, TOR3],
    ];
    for address_types in declarations {
        assert_eq!(
            OnionEndpoint::from_node_info(TOR3, &[TOR3], address_types, &detail)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidAddress
        );
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn detail_length_is_exact_and_trailing_data_is_refused() {
    let original = detail();
    for length in 0..original.len() {
        refused(&original[..length]);
    }
    let mut extra = original.clone();
    extra.push(0);
    refused(&extra);
    extra.extend_from_slice(&original);
    refused(&extra);
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn opaque_version_and_nonzero_port_are_enforced() {
    for version in [0, 2, u8::MAX] {
        let mut malformed = detail();
        malformed[0] = version;
        refused(&malformed);
    }
    let mut malformed = detail();
    malformed[1..3].fill(0);
    refused(&malformed);
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn onion_version_and_original_checksum_are_enforced() {
    let mut wrong_version = detail();
    // The final Base32 digit encodes the low five bits of onion version 3.
    assert_eq!(wrong_version[3 + 55], b'd');
    wrong_version[3 + 55] = b'c';
    refused(&wrong_version);

    let mut wrong_checksum = detail();
    // Digit 52 lies wholly within the two checksum bytes, leaving key/version intact.
    let checksum_digit = &mut wrong_checksum[3 + 52];
    *checksum_digit = if *checksum_digit == b'a' { b'b' } else { b'a' };
    refused(&wrong_checksum);
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn uppercase_invalid_base32_suffix_and_utf8_are_refused() {
    for replacement in [b'A', b'0', 0xff] {
        let mut malformed = detail();
        malformed[3] = replacement;
        refused(&malformed);
    }
    let mut wrong_suffix = detail();
    *wrong_suffix.last_mut().unwrap() = b'x';
    refused(&wrong_suffix);
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn urls_ips_dns_and_routing_hints_are_not_onion_details() {
    let url = format!("https://{HOST}");
    let routed = format!("{HOST}/redirect");
    for host in [
        url.as_str(),
        routed.as_str(),
        "127.0.0.1",
        "[::1]",
        "example.test",
        "tor://127.0.0.1:443",
    ] {
        let mut malformed = vec![1, 1, 187];
        malformed.extend_from_slice(host.as_bytes());
        let address = Address::new(scheme(), malformed.clone()).unwrap();
        assert!(OnionEndpoint::from_address(&address).is_err());
        refused(&malformed);
        // Even an otherwise correctly sized opaque blob cannot carry a locator.
        if malformed.len() < 65 {
            malformed.resize(65, b' ');
            refused(&malformed);
        }
    }
}
