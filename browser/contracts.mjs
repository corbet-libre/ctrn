// Controlled platform faults exercise the production JS state machine.
// Real Tor evidence is a separate HTTPS/private-network gate.
import { createTorJsOnionNode } from './tor-streams.mjs';
const check = (ok, label) => { if (!ok) throw new Error(`ctrn vector: ${label}`); };
const tick = async () => { for (let i = 0; i < 20; i++) await Promise.resolve(); };
const deferred = () => { let resolve; const promise = new Promise(r => {resolve = r;}); return {promise, resolve}; };
const host = 'a4dqobyha4dqobyha4dqobyha4dqobyha4dqobyha4dqobyha4dwc6ad.onion';
export async function runtimeVectors() {
  let now = 0, seq = 0, connections = 0, closed = 0, imported = false, key;
  const timers = new Map(), dials = [];
  const clock = {now: () => now, set: f => {timers.set(++seq, f); return seq;}, clear: id => timers.delete(id)};
  class TorClient {
    static async onionClientSupported() { return true; }
    static async onionStreamSupported() { return true; }
    static async onionServiceSupported() { return true; }
    async ready() {}
    close() { closed++; }
    connectOnion() { connections++; const d = deferred(); dials.push(d); return d.promise; }
    async hostOnionWithKey(port, maximum, deadline, bytes) {
      imported = bytes === key && bytes.length === 32 && bytes.every(n => n === 17);
      return {host, port, readiness:'running', close() {}, free() {}, accept() {return new Promise(() => {});} };
    }
  }
  const options = {gateway:'fixture', storage:{}, scope:new Uint8Array(32).fill(9),
    identity: {async onionKey(scope) {check(scope.every(n => n === 9), 'scope capability'); key = new Uint8Array(32).fill(17); return key;}},
    bootstrapDeadlineMs:1000, operationDeadlineMs:100, maximumStreams:2, clock,
    load: async () => ({TorClient, Log: class {}})};
  const node = await createTorJsOnionNode(options);
  const listener = await node.listen();
  check(imported && key.every(n => n === 0), 'scoped key imported and transfer wiped');
  let rejected = false;
  try { await node.connect('127.0.0.1',443); } catch { rejected = true; }
  check(rejected && connections === 0, 'invalid endpoint avoids platform');
  const first = node.connect(host,443).then(() => false, () => true);
  const second = node.connect(host,443).then(() => false, () => true);
  await tick();
  rejected = false;
  try { await node.connect(host,443); } catch { rejected = true; }
  check(rejected && connections === 2, 'pending dials consume capacity');
  node.close();
  check(await first && await second, 'stop rejects pending dials');
  let lateClosed = 0;
  for (const d of dials) d.resolve({close(){lateClosed++;},free(){}});
  await tick();
  check(lateClosed === 2 && closed === 1 && timers.size === 0, 'late streams disposed and timers released');
  listener.close();
  const next = await createTorJsOnionNode(options);
  const pending = next.connect(host,443).then(() => false, () => true);
  next.close();
  check(await pending, 'stop before platform scheduling');
  await tick();
  check(connections === 2, 'cancelled work never starts I/O');
  const timed = await createTorJsOnionNode(options);
  const expired = timed.connect(host,443).then(() => false, () => true);
  await tick();
  now = 100;
  for (const fire of [...timers.values()]) fire();
  check(await expired, 'deadline rejects pending I/O');
  dials.at(-1).resolve({close(){lateClosed++;},free(){}});
  await tick();
  timed.close();
  check(lateClosed === 3 && timers.size === 0, 'timeout disposes late results');

  const services = [], accepts = [], clientsClosedBeforeReuse = closed;
  class ListenerTorClient extends TorClient {
    async hostOnionWithKey(port) {
      const service = {
        host, port, readiness: 'running', closes: 0, frees: 0,
        close() { service.closes++; },
        free() { service.frees++; },
        accept() { const d = deferred(); accepts.push(d); return d.promise; },
      };
      services.push(service);
      return service;
    }
  }
  const reusable = await createTorJsOnionNode({
    ...options, load: async () => ({TorClient: ListenerTorClient, Log: class {}}),
  });
  const oldListener = await reusable.listen();
  oldListener.close();
  oldListener.close();
  check(services[0].closes === 1 && services[0].frees === 1, 'listener disposal is idempotent');
  const accepting = await reusable.listen();
  check(services.length === 2 && reusable.state === 'Ready', 'close permits a fresh service');
  const cancelled = accepting.accept().then(() => null, error => error.message);
  await tick();
  check(accepts.length === 1, 'original service accept is pending');
  accepting.close();
  check(await cancelled === 'ctrn:Unavailable', 'cancelled accept remains coarse after listener release');
  const currentListener = await reusable.listen();
  check(services.length === 3 && services[2].closes === 0, 'fresh service survives old accept cancellation');
  let cancelledStreamClosed = 0, cancelledStreamFreed = 0;
  accepts[0].resolve({close() { cancelledStreamClosed++; }, free() { cancelledStreamFreed++; }});
  await tick();
  oldListener.close();
  accepting.close();
  check(cancelledStreamClosed === 1 && cancelledStreamFreed === 1
    && services[2].closes === 0 && reusable.state === 'Ready', 'late old accept cannot close fresh service');
  currentListener.close();
  currentListener.close();
  reusable.close();
  reusable.close();
  check(services.every(service => service.closes === 1 && service.frees === 1)
    && closed === clientsClosedBeforeReuse + 1 && timers.size === 0,
    'all service generations and runtime released exactly once');

  // A stalled first handshake is retried once on a fresh circuit inside the
  // same operation deadline; establishment sends no application bytes.
  const events = [];
  let calls = 0;
  class RetryTorClient extends TorClient {
    connectOnion() {
      calls++;
      if (calls === 1) return Promise.reject(new Error('tor-js:OnionTransport'));
      const d = deferred(); dials.push(d); return d.promise;
    }
  }
  const retrying = await createTorJsOnionNode({...options,
    dialFirstAttemptMs: 50, dialObserver: (e) => events.push(e),
    load: async () => ({TorClient: RetryTorClient, Log: class {}})});
  const dial = retrying.connect(host, 443);
  await tick();
  check(calls === 2 && events.length === 1 && events[0].attempt === 1 && events[0].ok === false,
    'stalled first handshake is retried on a fresh circuit and reports the failure');
  dials.at(-1).resolve({close() {}, free() {}});
  const stream = await dial;
  check(calls === 2 && events.length === 2 && events[1].attempt === 2 && events[1].ok === true,
    'retry dials a fresh circuit and reports the recovery');
  check(typeof stream.read === 'function' && typeof stream.write === 'function', 'retried dial owns a stream');
  stream.close();
  retrying.close();

  // Two failed handshakes still fail closed and release the slot.
  const failures = [];
  const behavior = { fail: true };
  class FlakyTorClient extends TorClient {
    connectOnion() {
      connections++;
      if (behavior.fail) return Promise.reject(new Error('tor-js:OnionTransport'));
      const d = deferred(); dials.push(d); return d.promise;
    }
  }
  const failing = await createTorJsOnionNode({...options, maximumStreams: 1,
    dialObserver: (e) => failures.push(e),
    load: async () => ({TorClient: FlakyTorClient, Log: class {}})});
  let message = '';
  try { await failing.connect(host, 443); } catch (error) { message = error.message; }
  check(message === 'ctrn:Unavailable' && failures.length === 2
    && failures.every(e => e.ok === false), 'double failure stays coarse and reports both attempts');
  behavior.fail = false;
  const unblocked = failing.connect(host, 443);
  await tick();
  dials.at(-1).resolve({close() {}, free() {}});
  (await unblocked).close();
  check(failing.state === 'Ready', 'double failure releases its slot for the next dial');
  failing.close();
  check(await failing.connect(host, 443).then(() => false, () => true), 'stop rejects dials after double failure');

  // Preload warmup never throws, never leaves Ready, and closes its stream.
  let warmCloses = 0;
  class WarmTorClient extends TorClient {
    connectOnion() { connections++; const d = deferred(); dials.push(d); return d.promise; }
  }
  const warming = await createTorJsOnionNode({...options,
    load: async () => ({TorClient: WarmTorClient, Log: class {}})});
  check(await warming.warmup('127.0.0.1', 443) === false, 'invalid warmup target reports false');
  check(warming.state === 'Ready', 'invalid warmup keeps Ready');
  const warmingUp = warming.warmup(host, 443);
  await tick();
  dials.at(-1).resolve({close() { warmCloses++; }, free() {}});
  check(await warmingUp === true && warmCloses === 1, 'warmup closes its preload stream');
  const afterWarm = warming.connect(host, 443);
  await tick();
  dials.at(-1).resolve({close() {}, free() {}});
  (await afterWarm).close();
  check(connections >= 1 && warming.state === 'Ready', 'dial works after warmup without leaking slots');
  warming.close();
  check(await warming.warmup(host, 443) === false, 'warmup after stop reports false');
  let badConfig = '';
  try { await createTorJsOnionNode({...options, dialFirstAttemptMs: 0}); } catch (error) { badConfig = error.message; }
  check(badConfig === 'ctrn:InvalidConfiguration', 'non-positive first-attempt budget is refused');
  badConfig = '';
  try { await createTorJsOnionNode({...options, dialObserver: 'yes'}); } catch (error) { badConfig = error.message; }
  check(badConfig === 'ctrn:InvalidConfiguration', 'non-function observer is refused');
  // Existing nine groups plus dial retry on a fresh circuit, double-failure
  // slot release, and preload warmup that never throws.
  return 12;
}
