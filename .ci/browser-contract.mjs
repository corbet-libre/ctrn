// Disposable participants, genuine HTTPS browser -> Tor, entering through a
// WebRTC gateway (test networks) or volunteer Snowflake proxies (public).
import initCtrn, { SnowflakeTransport } from '/browser/pkg/ctrn.js';
import initFerry from '/ferry/pkg/cfry.js';
import { FramedStream } from '/ferry/streams.mjs';
import { createTorJsBackend } from '/browser/tor-streams.mjs';
import { runtimeVectors } from '/browser/contracts.mjs';
import * as implementation from '/torjs/entryPoints/wasm-file/index.js';
const check = (ok, label) => { if (!ok) throw new Error(`fixture: ${label}`); };
const same = (a, b) => a?.length === b.length && a.every((n, i) => n === b[i]);
export async function runTorRuntimeContract() {
  const progress = globalThis.__ctrnTorRuntime = {stage: 'initialization', passed: []};
  check(location.protocol === 'https:' && isSecureContext, 'HTTPS secure context');
  await Promise.all([initCtrn(), initFerry()]);
  check(await runtimeVectors() === 12, "controlled lifecycle vectors");
  progress.passed.push("controlled cancellation, pending capacity, deadlines and scoped-key transfer");
  const fixture = await (await fetch('/fixture.json')).json();
  const privateNetwork = fixture.testOnly === true;
  check(privateNetwork || fixture.testOnly === false, 'explicit fixture network');
  if (privateNetwork) check(fixture.arti.vanguards.mode === 'full', 'full vanguards');
  const snowflake = fixture.snowflake === true;
  check(!snowflake || (!privateNetwork && fixture.gateway === undefined), 'Snowflake only on the public network, without a gateway');
  if (snowflake) {
    progress.stage = 'Snowflake non-bridge refusal';
    const transport = SnowflakeTransport.torProject();
    try {
      for (const target of [fixture.nonRelayCanary, '203.0.113.1:9']) {
        let refused = false;
        try { (await transport.connect(target)).close(); }
        catch (error) { refused = error === 'ctrn:Unavailable'; }
        check(refused, 'Snowflake refuses addresses that are not configured bridges');
      }
    } finally { transport.close(); transport.free(); }
    progress.passed.push('Snowflake transport refuses every non-bridge address before any network use');
  } else {
  progress.stage = 'non-relay gateway rejection';
  const gateway = new implementation.KpsGateway(fixture.gateway);
  const refuse = async (target, reason) => {
    let rejected = false;
    try { const io = await gateway.connect(target, {signal: AbortSignal.timeout(15_000)}); io.close(); }
    catch (error) { rejected = String(error) === `Error: CONNECT ${target}: 403 ${reason}`; }
    check(rejected, 'gateway exact 403 before TCP');
  };
  try {
    await refuse(fixture.nonRelayCanary, privateNetwork
      ? 'target is not an advertised Tor relay' : 'connections to local addresses are forbidden');
    // Reserved documentation address cannot be a public Tor relay. This checks
    // the allowlist independently of the public gateway's local-address ban.
    if (!privateNetwork) await refuse('203.0.113.1:9', 'target is not an advertised Tor relay');
  } finally { gateway.close(); }
  progress.passed.push('actual KPS rejects non-relay before TCP connect');
  }
  // This fixture-only capability injects the private authorities. Production
  // factory options cannot inject Tor network configuration.
  class PrivateClient extends implementation.TorClient {
    constructor(options) { super({...options, testNetwork: JSON.stringify(fixture.arti)}); }
  }
  const nodes = [], listeners = [], frames = [];
  const seeds = new Map();
  const seed = index => {
    if (!seeds.has(index)) seeds.set(index, privateNetwork
      ? new Uint8Array(32).fill(index) : crypto.getRandomValues(new Uint8Array(32)));
    return seeds.get(index).slice();
  };
  const make = async (index) => {
    const n = await createTorJsBackend({...(snowflake ? {snowflake: true} : {gateway: fixture.gateway}),
      scope: new Uint8Array(32).fill(index),
      identity: {onionKey: async scope => {
        check(scope.length === 32 && scope.every(x => x === index), 'scope key capability');
        return seed(index);
      }},
      storage: new implementation.storage.MemoryStorage(), bootstrapDeadlineMs: privateNetwork ? 360_000 : 600_000,
      operationDeadlineMs: 60_000, maximumStreams: 8,
      load: async () => privateNetwork ? {...implementation, TorClient: PrivateClient} : implementation});
    nodes.push(n); return n;
  };
  try {
    progress.stage = 'two browser clients bootstrap';
    const [a, b] = await Promise.all([make(1), make(2)]);
    progress.stage = 'two onion publications';
    const [la, lb] = await Promise.all([a.listen(), b.listen()]);
    listeners.push(la, lb);
    check(!same(la.address.bytes, lb.address.bytes), 'independent onion identities');
    progress.passed.push('independent clients and onion services');
    for (const bytes of [new Uint8Array(), new Uint8Array(65), new TextEncoder().encode('127.0.0.1:443')]) {
      let refused = false;
      try { const io = await a.dial({scheme:'tor',bytes}); io.close(); } catch { refused = true; }
      check(refused, 'malformed endpoint');
    }
    progress.stage = 'framed onion duplex';
    const pending = lb.accept();
    const outbound = await a.dial(lb.address);
    const incoming = await pending;
    const options = {maximumBytes: 65536, timeoutMs: 60_000};
    const tx = new FramedStream(outbound, options), rx = new FramedStream(incoming, options);
    frames.push(tx, rx);
    for (let i = 0; i < 128; i++) {
      const bytes = new Uint8Array(i === 0 ? 0 : 1024).fill(i);
      await tx.sendFrame(bytes);
      const got = await rx.nextFrame(); check(same(got, bytes), 'payload equality');
      await rx.sendFrame(got);
      check(same(await tx.nextFrame(), bytes), 'echo equality');
    }
    progress.passed.push('128 full duplex frames including empty frame through Ferry wasm codec');
    progress.stage = 'route loss cancellation';
    const waitingRead = tx.nextFrame().then(() => false, () => true);
    const waitingAccept = la.accept().then(io => {io.close(); return false;}, () => true);
    a.network_changed();
    check(await waitingRead && await waitingAccept, 'loss revokes pending I/O');
    check(outbound.closed && a.health() === 'Degraded', 'loss closes owned stream');
    let failed = false;
    try { await a.dial(lb.address); } catch { failed = true; }
    check(failed, 'no fallback after loss');
    progress.passed.push('loss closes reads, accept and dial without direct fallback');
    progress.stage = 'restart with independent runtime';
    // A real restart: the previous runtime and its service are gone first.
    la.close(); listeners.splice(listeners.indexOf(la), 1);
    a.stop(); nodes.splice(nodes.indexOf(a), 1);
    const fresh = await make(1), lf = await fresh.listen(); listeners.push(lf);
    check(same(lf.address.bytes, la.address.bytes), 'Vault scope identity survives runtime restart');
    // Peers retry the whole exchange while the restarted service's new
    // descriptor propagates, within a bounded window (public directories take
    // minutes). Every failed attempt is recorded with its error.
    const exchangeUntil = Date.now() + (privateNetwork ? 60_000 : 300_000);
    progress.restartAttempts = [];
    let accepting = lf.accept();
    for (;;) {
      let fi, fj;
      try {
        const io = await b.dial(lf.address);
        const incoming = await accepting;
        accepting = lf.accept();
        fi = new FramedStream(io, options); fj = new FramedStream(incoming, options);
        frames.push(fi, fj);
        await fi.sendFrame(new Uint8Array([9, 8, 7]));
        check(same(await fj.nextFrame(), new Uint8Array([9, 8, 7])), 'restart frame');
        progress.restartAttempts.push({at: Date.now(), ok: true});
        break;
      } catch (error) {
        progress.restartAttempts.push({at: Date.now(), ok: false, error: String(error).slice(0, 200)});
        fi?.cancel(); fj?.cancel();
        if (Date.now() > exchangeUntil) throw error;
        await new Promise(resolve => setTimeout(resolve, 15_000));
      }
    }
    progress.passed.push('fresh runtime restores scoped onion identity and exchanges frames');
    check((await (await fetch('/__canary')).json()).connections === 0, 'zero direct canary connections');
    progress.stage = 'passed';
    return progress;
  } catch (error) {
    progress.error = String(error?.stack ?? error).slice(0, 2000);
    throw error;
  } finally {
    for (const frame of frames) frame.cancel();
    for (const l of listeners) l.close();
    for (const n of nodes) n.stop();
    for (const bytes of seeds.values()) bytes.fill(0);
  }
}
