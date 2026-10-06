// Controlled in-process byte streams for BrowserNetwork lifecycle tests only.
// No Tor implementation, transport authentication, or public-network claim.
const privateFailure = 'fixture-private-endpoint-key-payload';
const bump = (f, key) => { f.counts[key] = (f.counts[key] || 0) + 1; };
const failure = () => new Error(privateFailure);

function invoke(f, name, produce) {
  bump(f, name);
  if (f.rejects.has(name)) return Promise.reject(failure());
  if (!f.holds.has(name)) return Promise.resolve().then(produce);
  return new Promise((resolve, reject) => {
    const queue = f.pending.get(name) || [];
    queue.push({resolve, reject, produce});
    f.pending.set(name, queue);
  });
}
function controlledStream(f) {
  return {
    read(maximum) {
      f.maximum = maximum;
      return invoke(f, 'read', () => f.readValue);
    },
    write(bytes) {
      f.writes.push(Array.from(bytes));
      return invoke(f, 'write', () => undefined);
    },
    // Count every invocation, so the fixture cannot hide duplicate disposal.
    close() { bump(f, 'streamClose'); },
  };
}
function makeListener(f) {
  const listener = {
    closed: false, waiter: null,
    get address() { return f.address; },
    accept() {
      return invoke(f, 'accept', () => {
        if (listener.closed) throw failure();
        if (!f.peer) return f.stream;
        if (f.incoming.length) return f.incoming.shift();
        return new Promise((resolve, reject) => { listener.waiter = {resolve, reject}; });
      });
    },
    close() {
      bump(f, 'listenerClose');
      listener.closed = true;
      if (listener.waiter) { listener.waiter.reject(failure()); listener.waiter = null; }
      if (f.activeListener === listener) f.activeListener = null;
    },
  };
  return listener;
}
export function fixture(bytes) {
  const f = {
    counts: {}, holds: new Set(), rejects: new Set(), pending: new Map(),
    options: null, maximum: 0, writes: [], readValue: new Uint8Array(),
    address: {scheme: 'tor', bytes: bytes.slice()}, ready: true,
    activeListener: null, peer: null, incoming: [],
  };
  f.stream = controlledStream(f);
  f.backend = {
    scheme: 'tor',
    health() { return f.ready ? 'Ready' : 'Stopped'; },
    listen() {
      return invoke(f, 'listen', () => {
        const listener = makeListener(f);
        f.activeListener = listener;
        return listener;
      });
    },
    dial(endpoint) {
      f.dialAddress = endpoint;
      return invoke(f, 'dial', () => {
        if (!f.peer) return f.stream;
        const [local, remote] = channel(f, f.peer);
        const listener = f.peer.activeListener;
        if (listener?.waiter) { listener.waiter.resolve(remote); listener.waiter = null; }
        else f.peer.incoming.push(remote);
        return local;
      });
    },
    stop() { bump(f, 'stop'); f.ready = false; },
  };
  return f;
}
export function factory(f) {
  return options => {
    f.options = options;
    options.signal.addEventListener('abort', () => bump(f, 'abort'), {once: true});
    return invoke(f, 'factory', () => f.backend);
  };
}
export function restartFactory(previous, current) {
  let calls = 0;
  return options => factory(calls++ === 0 ? previous : current)(options);
}
export function count(f, name) { return f.counts[name] || 0; }
export function hold(f, name) { f.holds.add(name); }
export function release(f, name) {
  const pending = f.pending.get(name)?.shift();
  if (!pending) throw new Error('fixture operation was not invoked');
  try { pending.resolve(pending.produce()); } catch (error) { pending.reject(error); }
}
export function rejectNext(f, name) { f.rejects.add(name); }
export function readValue(f, value) { f.readValue = value; }
export function maximum(f) { return f.maximum; }
export function written(f) { return Uint8Array.from(f.writes.flat()); }
export function scope(f) { return f.options.scope; }
export function snowflake(f) { return f.options?.snowflake === true; }
export function signal(f) { return f.options?.signal instanceof AbortSignal; }
export function aborted(f) { return f.options?.signal.aborted === true; }
export function malformedAddress(f, mode) {
  const bytes = f.address.bytes.slice();
  if (mode === 'short') f.address.bytes = bytes.slice(1);
  else if (mode === 'plain') f.address.bytes = Array.from(bytes);
  else if (mode === 'scheme') f.address.scheme = 'direct';
  else if (mode === 'version') { bytes[0] = 255; f.address.bytes = bytes; }
  else if (mode === 'port') { bytes[1] = 0; bytes[2] = 0; f.address.bytes = bytes; }
  else if (mode === 'checksum') { bytes[3] = bytes[3] === 97 ? 98 : 97; f.address.bytes = bytes; }
  else throw new Error('unknown fixture mode');
}
export async function settle() {
  // A task boundary drains the promise continuations created by one Rust poll.
  await new Promise(resolve => setTimeout(resolve, 0));
}
export function link(a, b) { a.peer = b; b.peer = a; }

function channel(left, right) {
  const halves = [left, right].map(f => ({f, queue: [], waiting: null, closed: false, eof: false}));
  function drain(half) {
    if (!half.waiting) return;
    if (!half.queue.length && !half.eof && !half.closed) return;
    const {maximum, resolve} = half.waiting;
    half.waiting = null;
    if (!half.queue.length) { resolve(new Uint8Array()); return; }
    const first = half.queue[0];
    const out = first.slice(0, maximum);
    if (out.length === first.length) half.queue.shift();
    else half.queue[0] = first.slice(out.length);
    resolve(out);
  }
  return halves.map((half, index) => ({
    read(maximum) {
      bump(half.f, 'read');
      if (half.waiting) throw new Error('overlapping fixture reads');
      return new Promise(resolve => { half.waiting = {maximum, resolve}; drain(half); });
    },
    write(bytes) {
      bump(half.f, 'write');
      if (half.closed || halves[1 - index].closed) return Promise.reject(failure());
      // Preserve bytes, but fragment delivery to exercise original Ferry framing.
      for (let start = 0; start < bytes.length; start += 3) {
        halves[1 - index].queue.push(bytes.slice(start, start + 3));
      }
      drain(halves[1 - index]);
      return Promise.resolve();
    },
    close() {
      bump(half.f, 'streamClose');
      half.closed = true;
      halves[1 - index].eof = true;
      drain(half);
      drain(halves[1 - index]);
    },
  }));
}
