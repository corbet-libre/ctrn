# ctrn agent instructions

Write comments and documentation in English. Owned code forbids unsafe Rust
(`#![forbid(unsafe_code)]`, `src/lib.rs:2`).

## Build and test (lane: `~/agents/scratch/cbuild <lane> ...`)

- `fmt -p ctrn -- --check` (exit 0)
- `test -p ctrn --locked` (exit 0: 68 passed across lib, contracts,
  messages, node_info, browser_bridge, arti_preflight)
- `check -p ctrn --locked --target wasm32-unknown-unknown --lib` (exit 0)
- CI-only (GHA `.ci/verify.sh`): `clippy --locked --all-targets --all-features`
  (red locally: `io_other` lint under local 1.98, pre-existing), wasm exec
  vectors (`--target wasm32-unknown-unknown --test contracts --test messages`),
  private-Tor integration + coverage (`docs/CI.md`).

## Hard invariants (each with its enforcing test in `tests/`)

- No automatic fallback: route loss revokes streams and reachability; recovery
  is an explicit stop/start with a fresh generation (`docs/CONTRACT.md:8-12`):
  `lifecycle_capacity_loss_restart_and_scope`,
  `stale_bootstrap_cannot_revoke_restarted_generation`,
  `completed_bootstrap_cannot_override_stop_or_lost_readiness`.
- Only v1 onion endpoints reach the network; checksum and version are checked
  before I/O, IP/DNS/URL are unrepresentable (`docs/CONTRACT.md:18-19`):
  `endpoint_vectors_are_canonical_and_private`,
  `malformed_onion_version_checksum_and_alphabet_never_reach_transport`,
  `malformed_targets_never_reach_network`,
  `urls_ips_dns_and_routing_hints_are_not_onion_details` (`node_info.rs`).
- Every operation is bounded; cancellation releases permits and wakes waiters;
  no retry follows an unknown write (`docs/CONTRACT.md:22-26`):
  `cancelled_bootstrap_and_dial_do_not_leave_slots`,
  `deadlines_stop_and_regression_close_pending_work`,
  `loss_revokes_the_original_reply_and_does_not_replay` (`messages.rs`).
- Arti state is absolute and separate per scope; the keystore is memory-only
  with Full vanguards (`docs/CONTRACT.md:29-33`):
  `storage_must_be_absolute_separate_and_stopped_runtime_cannot_dial`,
  `unusable_arti_storage_fails_before_bootstrap_or_identity_use`,
  `corrupted_guard_state_refuses_bootstrap_without_requesting_identity`.
- Private-network vectors never prove public anonymity or scale; the HTTPS
  zero-direct-socket canary and 128-frame interop are separate CI gates
  (`README.md:24-30`, `docs/CONTRACT.md:45-47`,
  `docs/TRANSPORT-EVIDENCE.md`).

Pointers: `docs/CONTRACT.md`, `docs/CI.md`, `docs/TRANSPORT-EVIDENCE.md`.
