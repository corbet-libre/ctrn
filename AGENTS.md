# Agent instructions

Write all code comments and documentation in English.

## Product boundary

- Transport leaf for the Tor network, the fallback P2P backend under cmsh, including the WebSocket-to-Tor bridge.
- Implements the `cmsh` backend interface over Tor and ships the WebSocket-to-Tor bridge deployment.
- Payload-agnostic: never interprets or stores payloads.
- The bridge is stateless and relays only encrypted Tor traffic.
- Never decides fallback (that is `cmsh`).
- This crate is LGPL-3.0-only WITH LGPL-3.0-linking-exception. Do not add implementation code available only under the full GPL or AGPL.

## Quality boundary

- `cargo fmt --check`, `cargo clippy --all-targets` (no warnings),
  `cargo test` — all green before every commit. No local workstation
  builds; use GHA, Crow as fallback.
