//! Browser endpoint validation shared with native, including onion checksum.
use crate::OnionEndpoint;
use wasm_bindgen::prelude::*;
mod network;
pub use network::BrowserNetwork;
/// Checked Tor endpoint for the browser platform adapter.
#[wasm_bindgen(js_name=OnionEndpoint)]
pub struct BrowserEndpoint(OnionEndpoint);
#[wasm_bindgen(js_class=OnionEndpoint)]
impl BrowserEndpoint {
    /// Refuse URLs, direct addresses, malformed onions and invalid ports.
    #[wasm_bindgen(constructor)]
    pub fn new(host: &str, port: f64) -> Result<BrowserEndpoint, JsValue> {
        if !port.is_finite() || port.fract() != 0.0 || !(1.0..=65535.0).contains(&port) {
            return Err(JsValue::from_str("ctrn:InvalidAddress"));
        }
        OnionEndpoint::parse(host, port as u16)
            .map(Self)
            .map_err(|_| JsValue::from_str("ctrn:InvalidAddress"))
    }
    /// Decode the frozen opaque byte address inside the Tor adapter.
    #[wasm_bindgen(js_name = fromBytes)]
    pub fn from_bytes(bytes: &[u8]) -> Result<BrowserEndpoint, JsValue> {
        let bad = || JsValue::from_str("ctrn:InvalidAddress");
        let address = crate::Address::new(crate::scheme(), bytes.to_vec()).map_err(|_| bad())?;
        OnionEndpoint::from_address(&address)
            .map(Self)
            .map_err(|_| bad())
    }
    /// Opaque address bytes, passed through Mesh without interpretation.
    pub fn bytes(&self) -> Vec<u8> {
        self.0.address().bytes().to_vec()
    }

    /// Canonical Tor host, for the platform adapter only.
    #[wasm_bindgen(getter)]
    pub fn host(&self) -> String {
        self.0.host().to_owned()
    }
    /// Virtual port.
    #[wasm_bindgen(getter)]
    pub fn port(&self) -> u16 {
        self.0.port()
    }
}
