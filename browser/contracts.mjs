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
  return 6;
}
