# Agent instructions

Write code comments and documentation in English.

## Product boundary

- Tor transport leaf under Mesh; Arti native and pinned TorJS browser adapters.
- Launch backend is Tor. Veilid is separate; ctrn never chooses fallback.
- Own low-level Tor byte ports; cfry owns framing and stream lifecycle.
- Offer bounded message/call/reply operations to Mesh; never depend upward.
- Keys/storage/runtime/clock are injected; independent community identities.
- No direct peer sockets/DNS, payload interpretation, application acknowledgements or mailboxes.
- LGPL-3.0-only WITH LGPL-3.0-linking-exception. No GPL/AGPL-only implementation dependencies.
- Search maintained implementations and record choices in README.

## Quality boundary

- Do not run Cargo on the workstation. GitHub Actions runs current stable Rust,
  fmt, Clippy with warnings denied, native/wasm vectors and real private Tor.
- Tests need no external accounts. No deployment, publication or payments.
- First-party git dependencies follow main; lock exactly one revision per crate.
- Small imperative commits, no AI attribution; rebase before every main push.
