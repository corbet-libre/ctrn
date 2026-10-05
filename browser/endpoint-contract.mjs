import { OnionEndpoint } from './pkg/ctrn.js';

// JS-only contract for the actual generated OnionEndpoint wasm-bindgen class.
// The caller initializes the real ./pkg artifact first (see ENDPOINT-VECTORS.md).
// Fixture host matches browser/contracts.mjs. No network, TorClient, keys,
// crypto or host requests; only the initialized OnionEndpoint class is used.

const HOST = 'a4dqobyha4dqobyha4dqobyha4dqobyha4dqobyha4dqobyha4dwc6ad.onion';
const INVALID = 'ctrn:InvalidAddress';
// 8 numeric refusals + 3 accepted ports + bytes shape + subarray view +
// input mutation + output mutation + 2 invalid wire cases.
const EXPECTED = 17;

const fail = (label) => {
  throw new Error(`ctrn endpoint contract: ${label}`);
};
const check = (ok, label) => {
  if (!ok) fail(label);
};
const messageOf = (error) =>
  (typeof error === 'string' ? error : error?.message ?? String(error));
const same = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

export function runEndpointContract() {
  let passed = 0;
  const reject = (label, make) => {
    let owned = null;
    try {
      owned = make();
    } catch (error) {
      if (error instanceof Error && error.message.startsWith('ctrn endpoint contract:')) throw error;
      check(messageOf(error) === INVALID, label);
      passed++;
      return;
    } finally {
      try {
        owned?.free();
      } catch { /* disposal stays best effort */ }
    }
    fail(label);
  };
  const accept = (label, make, verify) => {
    let owned = null;
    try {
      try {
        owned = make();
      } catch {
        fail(label);
      }
      verify(owned);
      passed++;
    } finally {
      try {
        owned?.free();
      } catch { /* disposal stays best effort */ }
    }
  };
  const cases = [
    ['nan', NaN],
    ['pos-infinity', Infinity],
    ['neg-infinity', -Infinity],
    ['neg-zero', -0],
    ['zero', 0],
    ['fraction-1.5', 1.5],
    ['fraction-65535.5', 65535.5],
    ['above-range', 65536],
  ];
  for (const [label, port] of cases) reject(`numeric-${label}`, () => new OnionEndpoint(HOST, port));
  for (const port of [1, 443, 65535]) {
    accept(`port-${port}`, () => new OnionEndpoint(HOST, port), (owned) => {
      check(owned.host === HOST, `port-${port}`);
      check(owned.port === port, `port-${port}`);
    });
  }
  let seed = null;
  try {
    try {
      seed = new OnionEndpoint(HOST, 443);
    } catch {
      fail('seed-construct');
    }
    const canonical = seed.bytes();
    check(canonical instanceof Uint8Array && canonical.length === 65, 'bytes-shape');
    check(canonical[0] === 1 && ((canonical[1] << 8) | canonical[2]) === 443, 'bytes-port-443');
    passed++;
    const wider = new Uint8Array(canonical.length + 2);
    wider[0] = 0xaa;
    wider[wider.length - 1] = 0xbb;
    wider.set(canonical, 1);
    const view = wider.subarray(1, 1 + canonical.length);
    check(view.byteOffset !== 0, 'view-offset');
    check(wider[0] === 0xaa && wider[wider.length - 1] === 0xbb, 'view-sentinels');
    let lived = null;
    try {
      try {
        lived = OnionEndpoint.fromBytes(view);
      } catch {
        fail('view-fromBytes');
      }
      check(lived.host === HOST, 'view-fromBytes');
      check(lived.port === 443, 'view-fromBytes');
      check(same(lived.bytes(), canonical), 'view-fromBytes');
      passed++;
      view.fill(0);
      check(wider[0] === 0xaa, 'input-mutation-sentinel');
      check(lived.host === HOST && lived.port === 443, 'input-mutation-owner');
      check(same(lived.bytes(), canonical), 'input-mutation-owner');
      passed++;
      const snapshot = lived.bytes();
      snapshot.fill(0);
      check(lived.host === HOST && lived.port === 443, 'output-mutation-owner');
      check(same(lived.bytes(), canonical), 'output-mutation-owner');
      passed++;
    } finally {
      try {
        lived?.free();
      } catch { /* disposal stays best effort */ }
    }
    const nul = canonical.slice();
    nul[10] = 0;
    reject('nul-address', () => OnionEndpoint.fromBytes(nul));
    const text = canonical.slice();
    text[10] = 0xff;
    reject('utf8-address', () => OnionEndpoint.fromBytes(text));
  } finally {
    try {
      seed?.free();
    } catch { /* disposal stays best effort */ }
  }
  check(passed === EXPECTED, 'vector-count');
  return passed;
}
