//! The crate's integration tests in one binary.
//!
//! Every former `tests/<name>.rs` that the host runs is a module here, so a warm edit loop
//! links one test executable instead of one per file. The test names keep their module prefix
//! (`<name>::<test>`). `browser_bridge` stays its own wasm32 target: `.ci/v01-browser-bridge.py`
//! compiles and runs exactly that suite in a real browser. `tests/support` stays (the library
//! compiles four of its files via `#[path]`), so `arti_preflight` reaches its log helper with
//! `#[path = "../support/arti_init_log.rs"]`.
mod arti_preflight;
mod contracts;
mod messages;
mod node_info;
