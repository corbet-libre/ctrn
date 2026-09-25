# ctrn

**Transport leaf for the Tor network.**

`ctrn` will connect `cmsh` to the Tor network (Arti native and in WebAssembly, onion services), the fallback backend, and deploy the stateless WebSocket-to-Tor bridge for browsers.

Status: name reserved, no implementation yet.

## Boundaries

What it does:

- Implements the `cmsh` backend interface over Tor and ships the WebSocket-to-Tor bridge deployment.

What it never does:

- Payload-agnostic: never interprets or stores payloads.
- The bridge is stateless and relays only encrypted Tor traffic.
- Never decides fallback (that is `cmsh`).

## License

Copyright 2026 Julian Y. Richard Corbet. Licensed under
[LGPL-3.0-only](LICENSES/LGPL-3.0-only.txt)
[WITH LGPL-3.0-linking-exception](LICENSES/LGPL-3.0-linking-exception.txt).
See [LICENSE.md](LICENSE.md).
