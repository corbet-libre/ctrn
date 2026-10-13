// Private promise ownership for the Rust Tor driver. No endpoint or key API is
// exported through the product door. The enclosing trusted factory constructs
// the qualified createTorJsBackend with scoped storage and Keys-held identity.
const closed = () => new Error('ctrn:Closed');
const disposed = new WeakMap();
const dispose = (value, method = 'close') => {
  if ((typeof value !== 'object' || value === null) && typeof value !== 'function') return;
  let methods = disposed.get(value);
  if (!methods) { methods = new Set(); disposed.set(value, methods); }
  if (methods.has(method)) return;
  // Cancellation, explicit close and Rust Drop may all release one resource.
  // Mark it before calling user code so reentrant cleanup is also idempotent.
  methods.add(method);
  try { value?.[method]?.(); } catch { /* Rust exposes only coarse failures. */ }
};

function operation(invoke, release, cancelOwner = () => {}) {
  let phase = 'pending', result;
  const promise = Promise.resolve().then(() => {
    if (phase !== 'pending') throw closed();
    return invoke();
  }).then(value => {
    if (phase === 'cancelled') { release(value); throw closed(); }
    result = value; phase = 'ready';
  }, () => { if (phase !== 'cancelled') phase = 'failed'; throw closed(); });
  // A dropped Rust future still owns a late result through this continuation.
  promise.catch(() => {});
  return {
    promise,
    take() {
      if (phase !== 'ready') throw closed();
      phase = 'taken'; const value = result; result = undefined; return value;
    },
    cancel() {
      if (phase !== 'pending' && phase !== 'ready') return;
      phase = 'cancelled'; cancelOwner(); release(result); result = undefined;
    },
  };
}

export function start(factory, scope) {
  if (typeof factory !== 'function' || !(scope instanceof Uint8Array) || scope.length !== 32) throw closed();
  const abort = new AbortController();
  return operation(() => factory({scope: scope.slice(), snowflake: true, signal: abort.signal}),
    value => dispose(value, 'stop'), () => abort.abort());
}
export function listen(backend) {
  return operation(() => backend.listen(), dispose);
}
export function dial(backend, bytes) {
  return operation(() => backend.dial({scheme: 'tor', bytes}), dispose);
}
export function accept(listener) {
  // The JS listener's accept loop can wait indefinitely for a peer. Cancelling
  // that operation ends this listener; a later accept must not overlap it.
  return operation(() => listener.accept(), dispose, () => dispose(listener));
}
export function read(stream, maximum) {
  return operation(() => stream.read(maximum), () => {}, () => dispose(stream));
}
export function write(stream, bytes) {
  return operation(() => stream.write(bytes), () => {}, () => dispose(stream));
}
export function promise(pending) { return pending.promise; }
export function take(pending) { return pending.take(); }
export function cancel(pending) { pending.cancel(); }
export function close(value) { dispose(value); }
export function stop(value) { dispose(value, 'stop'); }
export function ready(backend) {
  try { return backend?.scheme === 'tor' && backend.health() === 'Ready'; }
  catch { return false; }
}
export function address(listener) {
  const value = listener.address;
  if (value?.scheme !== 'tor' || !(value.bytes instanceof Uint8Array) || value.bytes.length !== 65) throw closed();
  return value.bytes.slice();
}
