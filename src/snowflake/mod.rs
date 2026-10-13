//! Snowflake: the browser's entry into Tor without infrastructure of ours.
//!
//! A browser cannot open TCP connections, so Arti reaches its bridge through
//! a volunteer Snowflake proxy over WebRTC. The Tor Project broker matches the
//! client with a proxy (STUN handles NAT traversal), the proxy relays bytes to
//! the Snowflake server, and the server hands them to the bridge. Arti
//! authenticates the bridge end to end, so proxies only see encrypted bytes.
//!
//! Written from the Snowflake protocol and the Tor Project's BSD-licensed Go
//! client, layered like the reference:
//!
//! `Tor channel bytes → smux stream → KCP → encapsulated packets → data channel`
//!
//! The KCP session is keyed by a random client ID, not by the proxy, so it
//! survives proxy churn: a stale or closed proxy is replaced through a new
//! broker exchange and the same session continues.
//!
//! Everything except the browser driver is sans-IO and tested natively.
#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]

pub(crate) mod broker;
pub(crate) mod config;
pub(crate) mod encapsulation;
pub(crate) mod session;
pub(crate) mod smux;
#[cfg(target_arch = "wasm32")]
mod web;
