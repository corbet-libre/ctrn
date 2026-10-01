"""Apply ctrn's mandatory Vault-key boundary after the inherited service patches.

These exact replacements work with both production and diagnostic overlays;
unknown upstream shapes fail. Crypto and key storage remain Arti's own.
"""
from pathlib import Path


def replace(path, old, new):
    contents = path.read_text()
    if contents.count(old) != 1:
        raise RuntimeError('unrecognized scoped identity patch input')
    path.write_text(contents.replace(old, new))


def apply(root: Path):
    manifest = root / 'crates/tor-js-wasm/Cargo.toml'
    replace(manifest, '[dependencies]\n', '[dependencies]\nzeroize = "1.8"\n')
    service = root / 'crates/tor-js-wasm/src/onion_service.rs'
    replace(service, '#[wasm_bindgen(js_name = hostOnion)]', '#[wasm_bindgen(js_name = hostOnionWithKey)]')
    replace(service,
        'pub fn host_onion(&self, port: f64, maximum_streams: f64, deadline_ms: f64) -> js_sys::Promise {',
        'pub fn host_onion_with_key(&self, port: f64, maximum_streams: f64, deadline_ms: f64, onion_key: Vec<u8>) -> js_sys::Promise {\n'
        '        let onion_key = zeroize::Zeroizing::new(onion_key);')
    replace(service,
        '            let port = integer(port, 65535)? as u16;',
        '            let seed: &[u8; 32] = onion_key.as_slice().try_into().map_err(|_| failure())?;\n'
        '            let pair = tor_llcrypto::pk::ed25519::Keypair::from_bytes(seed);\n'
        '            let key = tor_hscrypto::pk::HsIdKeypair::from(tor_llcrypto::pk::ed25519::ExpandedKeypair::from(&pair));\n'
        '            let port = integer(port, 65535)? as u16;')
    replace(service, 'client.launch_onion_service(config)', 'client.launch_onion_service_with_hsid(config, key)')
    client = root / 'src/TorClient.ts'
    replace(client,
        'async hostOnion(port: number, maximumStreams: number, deadlineMs: number)',
        'async hostOnionWithKey(port: number, maximumStreams: number, deadlineMs: number, onionKey: Uint8Array)')
    replace(client, 'return client.hostOnion(port, maximumStreams, deadlineMs);',
        'return client.hostOnionWithKey(port, maximumStreams, deadlineMs, onionKey);')
