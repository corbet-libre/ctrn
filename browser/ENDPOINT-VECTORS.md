# Endpoint contract vectors (browser)

`browser/endpoint-contract.mjs` checks the real generated `OnionEndpoint`
wasm-bindgen class: JS `f64` port narrowing, typed-array view and ownership
semantics, and wasm export behaviour. It differs from the Rust parser vectors
by covering only what Rust cannot see (NaN, infinities, `-0`, fractionals,
nonzero-offset subarrays, input/output copy ownership). Parser truth lives in
[`src/browser.rs`](../src/browser.rs) and [`src/endpoint.rs`](../src/endpoint.rs);
the import path and fixture host match [`tor-streams.mjs`](./tor-streams.mjs)
and [`contracts.mjs`](./contracts.mjs).

## Caller initialization (real `./pkg` artifact)

```js
import init from './pkg/ctrn.js';
await init();
import { runEndpointContract } from './endpoint-contract.mjs';
const passed = runEndpointContract(); // 17
```

`runEndpointContract()` uses only the initialized `OnionEndpoint` class: no
network, `TorClient`, keys, crypto or host requests. It returns the passed
vector count and throws `ctrn endpoint contract: <label>` on failure; the
expected wasm refusal string is `ctrn:InvalidAddress`.

## Status

Not executed locally here: static review only (`git diff --check`). Real
browser execution belongs to the owner.

Integration gap: no CI target selects this module yet. The owner must add a
browser gate that builds `browser/pkg`, initializes it as
[`.ci/browser-contract.mjs`](../.ci/browser-contract.mjs) does, and calls
`runEndpointContract()`; this package makes no CI edits.
