//! The crate's integration tests in one binary.
//!
//! Every former `tests/<name>.rs` that the host runs is a module here, so a warm edit loop links
//! one test executable instead of one per file. The test names keep their module prefix
//! (`<name>::<test>`). `contracts` and `messages` stay separate: the repo's wasm32 CI leg drives
//! them by name (`.ci/verify.sh:49`, `.github/workflows/ci.yml:88`). `tests/support` stays (the
//! library compiles four of its files via `#[path]`), so `arti_preflight` reaches its log helper
//! with `#[path = "../support/arti_init_log.rs"]`.
mod arti_preflight;
mod browser_bridge;
mod node_info;
