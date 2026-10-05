import { OnionEndpoint } from './pkg/ctrn.js';

// Hostile JS string-to-Wasm host vectors for the real OnionEndpoint class.
// Caller initializes ./pkg/ctrn.js first, as the existing browser gate does.
// Complements endpoint-contract.mjs numeric/view vectors without repeating them.

const HOST = 'a4dqobyha4dqobyha4dqobyha4dqobyha4dqobyha4dqobyha4dwc6ad.onion';
const INVALID = 'ctrn:InvalidAddress';

const fail = (label) => {
  throw new Error(`ctrn host contract: ${label}`);
};
const check = (ok, label) => {
  if (!ok) fail(label);
};
const messageOf = (error) =>
  (typeof error === 'string' ? error : error?.message ?? String(error));

export function runEndpointHostContract() {
  const tail = HOST.slice(1);
  const cases = [
    ['leading-space', ' ' + HOST],
    ['trailing-newline', HOST + '\n'],
    ['leading-bom', '\uFEFF' + HOST],
    ['trailing-nul', HOST + '\u0000'],
    ['fullwidth-first', '\uFF41' + tail],
    ['lookalike-cyrillic', '\u0430' + tail],
    ['lone-surrogate', '\uD800' + tail],
    ['boundary-ideographic-stop', HOST.slice(0, 56) + '\u3002' + 'onion'],
    ['url-prefix', 'https://' + HOST],
    ['userinfo-prefix', 'user@' + HOST],
    ['port-suffix', HOST + ':443'],
  ];
  let passed = 0;
  for (const [label, hostile] of cases) {
    let owned = null;
    try {
      owned = new OnionEndpoint(hostile, 443);
    } catch (error) {
      const message = messageOf(error);
      check(message === INVALID, label);
      check(!message.includes('.onion') && !message.includes(hostile), label);
      passed++;
    } finally {
      try {
        owned?.free();
      } catch { /* disposal stays best effort */ }
    }
    check(owned === null, label);
  }
  let control = null;
  try {
    try {
      control = new OnionEndpoint(HOST, 443);
    } catch {
      fail('positive-control');
    }
    check(control.host === HOST, 'positive-control');
    check(control.port === 443, 'positive-control');
    passed++;
  } finally {
    try {
      control?.free();
    } catch { /* disposal stays best effort */ }
  }
  check(passed === cases.length + 1, 'vector-count');
  return passed;
}
