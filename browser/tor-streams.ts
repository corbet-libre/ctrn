import { OnionEndpoint, SnowflakeTransport } from './pkg/ctrn.js';

type Timer = ReturnType<typeof setTimeout>;
type State = 'Bootstrapping' | 'Ready' | 'Stopped';
interface Clock {
  now(): number;
  set(callback: () => void, milliseconds: number): Timer;
  clear(timer: Timer | undefined): void;
}
interface Disposable { close?(): unknown; free?(): unknown }
interface RawStream extends Disposable {
  read(maximum: number, milliseconds: number): Promise<unknown>;
  write(bytes: Uint8Array, milliseconds: number): Promise<unknown>;
}
interface RawService extends Disposable {
  host: string;
  port: number;
  readiness: string;
  accept(milliseconds: number): Promise<RawStream | null>;
}
interface TorClientInstance extends Disposable {
  ready(): Promise<unknown>;
  connectOnion(host: string, port: number, milliseconds: number): Promise<RawStream>;
  hostOnionWithKey(port: number, maximumStreams: number, milliseconds: number, key: Uint8Array): Promise<RawService>;
}
interface TorClientOptions {
  gateway?: string[];
  socketProvider?: ReturnType<typeof snowflakeProvider>;
  bridges?: ReturnType<SnowflakeTransport['bridgeLines']>;
  storage?: unknown;
  log: unknown;
  logLevel: string;
}
/** Maintained TorJS service-stage API; no stock/fallback implementation. */
export interface TorImplementation {
  TorClient: {
    new(options: TorClientOptions): TorClientInstance;
    onionClientSupported?(): boolean | Promise<boolean>;
    onionStreamSupported?(): boolean | Promise<boolean>;
    onionServiceSupported?(): boolean | Promise<boolean>;
  };
  Log: new(options: { rawLog: (...args: unknown[]) => void }) => unknown;
  storage: { MemoryStorage: new() => unknown };
}
export interface OnionIdentity {
  onionKey(scope: Uint8Array): Uint8Array | Promise<Uint8Array>;
}
export interface DialAttempt {
  attempt: number;
  elapsedMs: number;
  ok: boolean;
}
export interface TorOptions {
  gateway?: string | string[];
  snowflake?: true | Record<string, unknown>;
  storage?: unknown;
  scope: Uint8Array;
  identity: OnionIdentity;
  bootstrapDeadlineMs: number;
  operationDeadlineMs: number;
  maximumStreams?: number;
  /** First dial attempt budget in ms (default 30_000). The single retry, if
   * needed, uses whatever the operation deadline still has left. */
  dialFirstAttemptMs?: number;
  /** Redacted per-attempt dial progress (attempt number, timing, outcome).
   * Never receives routes, endpoints or dependency diagnostics. */
  dialObserver?: (attempt: DialAttempt) => void;
  clock?: Clock;
  load?: () => Promise<TorImplementation>;
  signal?: AbortSignal;
}
interface OwnedStream {
  readonly closed: boolean;
  read(maximum?: number, milliseconds?: number): Promise<Uint8Array>;
  write(bytes: Uint8Array, milliseconds?: number): Promise<void>;
  close(): void;
}
interface Address { scheme: string; bytes: Uint8Array }

const failure = () => new Error('ctrn:Unavailable');
const invalid = () => new Error('ctrn:InvalidConfiguration');
const bounded = (n: unknown, max: number): n is number => Number.isSafeInteger(n) && (n as number) >= 1 && (n as number) <= max;
const systemClock: Clock = { now: () => performance.now(), set: (f, ms) => setTimeout(f, ms), clear: id => clearTimeout(id) };
function dispose(value?: Disposable | null) {
  try { Promise.resolve(value?.close!()).catch(() => {}); } catch { /* redact dependency errors */ }
  try { value?.free!(); } catch { /* disposal remains best effort */ }
}

/** TorJS socket provider over Snowflake: Arti dials its bridges, and each
 * dial becomes a Snowflake session through a volunteer proxy. Glue only; the
 * transport and its flow control live in Rust.
 */
function snowflakeProvider(transport: SnowflakeTransport) {
  return {
    gateway: undefined,
    async connect(address: string) {
      const socket = await transport.connect(address);
      let closed = false;
      const close = () => { if (!closed) { closed = true; socket.close(); socket.free(); } };
      return {
        readable: new ReadableStream<Uint8Array>({
          async pull(controller) {
            let chunk;
            try { chunk = closed ? null : await socket.read(); } catch (error) { close(); throw error; }
            if (chunk) controller.enqueue(chunk); else { controller.close(); close(); }
          },
          cancel: close,
        }, { highWaterMark: 0 }),
        writable: new WritableStream<Uint8Array>({ write: chunk => socket.write(chunk), close, abort: close }),
        close,
      };
    },
    close() { transport.close(); },
  };
}

/** Tor-only byte runtime; framing belongs to Mesh. `load` is the trusted
 * platform network port, also used to exercise the pinned private-network build.
 * The caller supplies community-local storage and exactly one entry into Tor:
 * `snowflake` (`true` for the Tor Project's public set-up, or an explicit
 * configuration) or, for private test networks only, an explicit gateway list.
 */
export async function createTorJsOnionNode({ gateway, snowflake, storage, scope, identity, bootstrapDeadlineMs,
  operationDeadlineMs, maximumStreams = 64, dialFirstAttemptMs = 30_000, dialObserver, clock = systemClock,
  load = () => import('tor-js/wasm-file'), signal }: Partial<TorOptions> = {}) {
  const gateways = gateway === undefined ? [] : typeof gateway === 'string' ? [gateway] : gateway;
  const viaSnowflake = snowflake !== undefined;
  if (viaSnowflake === (gateway !== undefined)
      || (viaSnowflake && snowflake !== true && (typeof snowflake !== 'object' || snowflake === null))
      || (!viaSnowflake && (!Array.isArray(gateways) || gateways.length < 1 || gateways.length > 16
        || [...gateways].some(x => typeof x !== 'string' || !x.length || x.length > 4096)))
      || !bounded(bootstrapDeadlineMs, 600_000) || !bounded(operationDeadlineMs, 60_000)
      || !bounded(maximumStreams, 64)
      || (dialFirstAttemptMs !== undefined && !bounded(dialFirstAttemptMs, 60_000))
      || (dialObserver !== undefined && typeof dialObserver !== 'function')) throw invalid();
  if (!(scope instanceof Uint8Array) || scope.length !== 32 || typeof identity?.onionKey !== "function") throw invalid();
  let transport: SnowflakeTransport | undefined;
  try {
    transport = !viaSnowflake ? undefined
      : snowflake === true ? SnowflakeTransport.torProject() : new SnowflakeTransport(JSON.stringify(snowflake));
  } catch { throw invalid(); }
  const scoped = scope.slice();
  const entries = [...gateways];
  const closedSignal = new AbortController();
  let state: State = 'Bootstrapping', client: TorClientInstance, listener: { close(): void } | undefined, slots = 0, last = clock.now();
  const streams = new Set<OwnedStream>();
  const close = () => {
    if (state === 'Stopped') return;
    state = 'Stopped'; closedSignal.abort(); listener?.close();
    for (const stream of streams) stream.close();
    streams.clear(); dispose(client); dispose(transport);
    signal?.removeEventListener('abort', close);
  };
  if (signal?.aborted) { close(); throw failure(); }
  signal?.addEventListener('abort', close, { once: true });
  async function run<T>(operation: () => T | PromiseLike<T>, ms: number, discard?: (value: T) => void, abort = closedSignal.signal): Promise<T> {
    const start = clock.now(), deadline = start + ms;
    let active = true, timer: Timer | undefined, rejectAbort: (() => void) | undefined;
    try {
      if (start < last || !Number.isFinite(deadline) || abort.aborted) throw failure();
      last = start;
      return await Promise.race([
        Promise.resolve().then(() => {
          if (!active || abort.aborted) throw failure();
          return operation();
        }).then(value => {
          const now = clock.now();
          if (!active || abort.aborted || now < last || now >= deadline) {
            discard?.(value); throw failure();
          }
          last = now; return value;
        }),
        new Promise<never>((_, reject) => {
          timer = clock.set(() => reject(failure()), ms);
          rejectAbort = () => reject(failure());
          abort.addEventListener('abort', rejectAbort, { once: true });
        }),
      ]);
    } catch { throw failure(); }
    finally { active = false; clock.clear(timer); abort.removeEventListener('abort', rejectAbort!); }
  }
  const reserve = () => {
    if (state !== 'Ready' || slots >= maximumStreams) throw failure();
    slots++;
    let held = true;
    return () => { if (held) { held = false; slots--; } };
  };
  function own(raw: RawStream, release: () => void): OwnedStream {
    if (state !== 'Ready') { dispose(raw); release(); throw failure(); }
    let ended = false, reading = false, writing = false;
    const abort = new AbortController();
    const stream: OwnedStream = {
      get closed() { return ended; },
      async read(maximum = 65536, ms = operationDeadlineMs) {
        if (ended || reading || !bounded(maximum, 65536) || !bounded(ms, operationDeadlineMs!)) throw failure();
        reading = true;
        try {
          const bytes = await run(() => raw.read(maximum, ms), ms, undefined, abort.signal);
          if (!(bytes instanceof Uint8Array) || bytes.length > maximum) throw failure();
          if (!bytes.length) stream.close();
          return bytes;
        } catch { stream.close(); throw failure(); }
        finally { reading = false; }
      },
      async write(bytes: Uint8Array, ms = operationDeadlineMs) {
        if (ended || writing || !(bytes instanceof Uint8Array) || !bytes.length
            || bytes.length > 1024 * 1024 + 4 || !bounded(ms, operationDeadlineMs!)) throw failure();
        writing = true;
        try { await run(() => raw.write(bytes, ms), ms, undefined, abort.signal); }
        catch { stream.close(); throw failure(); }
        finally { writing = false; }
      },
      close() {
        if (ended) return;
        ended = true; abort.abort(); dispose(raw); release(); streams.delete(stream);
      },
    };
    streams.add(stream); return stream;
  }
  try {
    const start = clock.now();
    const implementation = await run(load, bootstrapDeadlineMs);
    const { TorClient, Log } = implementation;
    const supported = await run(async () =>
      await TorClient?.onionClientSupported?.() === true
      && await TorClient?.onionStreamSupported?.() === true
      && await TorClient?.onionServiceSupported?.() === true,
      Math.max(1, bootstrapDeadlineMs - (clock.now() - start)));
    if (!supported || closedSignal.signal.aborted) throw failure();
    const entry = transport
      ? { socketProvider: snowflakeProvider(transport), bridges: transport.bridgeLines() }
      : { gateway: entries };
    client = new TorClient({ ...entry, storage, log: new Log({ rawLog: () => {} }), logLevel: 'error' });
    if (typeof client.hostOnionWithKey !== "function") throw failure();
    const remaining = bootstrapDeadlineMs - (clock.now() - start);
    if (remaining <= 0) throw failure();
    await run(() => client.ready(), remaining);
    if (closedSignal.signal.aborted) throw failure();
    state = 'Ready';
  } catch { close(); throw failure(); }
  const observe = (attempt: number, started: number, ok: boolean) => {
    try { dialObserver?.({ attempt, elapsedMs: clock.now() - started, ok }); } catch { /* observer never breaks a dial */ }
  };
  /** One establishment attempt: Arti enforces the per-attempt budget, the
   * outer run enforces the remaining operation budget and stop. */
  const attemptConnect = (target: string, targetPort: number, ms: number, remaining: number) =>
    run(() => client.connectOnion(target, targetPort, ms), remaining, dispose);
  return {
    get state() { return state; },
    /** Preload dial: establish and immediately close a circuit to the next
     * operation's target while the app still preloads, so the timed dial
     * reuses warm circuits and a fetched HS descriptor. Never throws and
     * never changes node state; call sequentially before the first dial. */
    async warmup(host: string, port: number, ms = Math.min(30_000, operationDeadlineMs!)) {
      try {
        if (state !== 'Ready' || !bounded(Math.floor(ms), operationDeadlineMs!)) return false;
        const checked = new OnionEndpoint(host, port);
        const target = checked.host, targetPort = checked.port; checked.free();
        const release = reserve();
        try {
          dispose(await attemptConnect(target, targetPort, Math.floor(ms), Math.floor(ms)));
          release(); return true;
        } catch { release(); return false; }
      } catch { return false; }
    },
    async connect(host: string, port: number) {
      const checked = new OnionEndpoint(host, port);
      const target = checked.host, targetPort = checked.port; checked.free();
      const release = reserve();
      // Dial establishment sends no application bytes, so one retry of the
      // handshake on a fresh circuit stays inside "no retry follows an
      // unknown write". Both attempts share the one operation deadline; the
      // deadline itself is never raised. The fresh circuit also leaves any
      // stalled Snowflake proxy behind: the Rust driver replaces a proxy
      // that delivers nothing for 20 s on its own.
      const started = clock.now();
      const firstBudget = Math.min(dialFirstAttemptMs!, operationDeadlineMs!);
      try {
        const firstStart = clock.now();
        try {
          const remaining = Math.max(1, Math.floor(operationDeadlineMs! - (clock.now() - started)));
          const stream = own(await attemptConnect(target, targetPort,
            Math.max(1, Math.min(firstBudget, remaining)), remaining), release);
          observe(1, firstStart, true);
          return stream;
        } catch { observe(1, firstStart, false); }
        if (state !== 'Ready') throw failure();
        const secondStart = clock.now();
        try {
          const remaining = Math.floor(operationDeadlineMs! - (secondStart - started));
          if (remaining < 1) throw failure();
          const stream = own(await attemptConnect(target, targetPort, remaining, remaining), release);
          observe(2, secondStart, true);
          return stream;
        } catch { observe(2, secondStart, false); throw failure(); }
      } catch { release(); throw failure(); }
    },
    async listen({ port = 443, maximumStreams: maximum = 32, deadlineMs = bootstrapDeadlineMs } = {}) {
      if (state !== 'Ready' || listener || !bounded(port, 65535) || !bounded(maximum, 32)
          || !bounded(deadlineMs, 600_000)) throw invalid();
      listener = { close() {} };
      let service: RawService | undefined;
      try {
        const keyStarted = clock.now();
        const wipe = (key: Uint8Array) => { if (key instanceof Uint8Array) key.fill(0); };
        const key = await run(() => identity!.onionKey(scoped.slice()), deadlineMs, wipe);
        try {
          if (!(key instanceof Uint8Array) || key.length !== 32) throw failure();
          const remaining = Math.floor(deadlineMs - (clock.now() - keyStarted));
          if (remaining <= 0) throw failure();
          service = await run(() => client.hostOnionWithKey(port, maximum, remaining, key), remaining, dispose);
        } finally { wipe(key); }
        const checked = new OnionEndpoint(service.host, service.port);
        const host = checked.host, actualPort = checked.port; checked.free();
        if (actualPort !== port || !['running', 'degraded-reachable'].includes(service.readiness)) throw failure();
        let ended = false, accepting = false;
        const abort = new AbortController();
        const published = {
          host, port,
          async accept() {
            if (ended || accepting || state !== 'Ready') throw failure();
            const release = reserve(); accepting = true;
            try {
              while (!ended && state === 'Ready') {
                const ms = Math.max(1, Math.floor(operationDeadlineMs / 2));
                const raw = await run(() => service!.accept(ms), operationDeadlineMs, dispose, abort.signal);
                if (raw !== null) return own(raw, release);
              }
              throw failure();
            } catch { release(); published.close(); throw failure(); }
            finally { accepting = false; }
          },
          close() {
            if (ended) return;
            ended = true; abort.abort(); dispose(service);
            if (listener === published) listener = undefined;
          },
        };
        listener = published;
        return published;
      } catch { dispose(service); close(); throw failure(); }
    },
    networkChanged() { close(); }, close,
  };
}


/** Transport-neutral browser backend port. Only this adapter interprets Tor
 * endpoints; Mesh receives scheme/bytes and raw byte I/O, with no onion types.
 */
export async function createTorJsBackend(options?: Partial<TorOptions>) {
  const node = await createTorJsOnionNode(options);
  let lost = false;
  return {
    scheme: 'tor',
    capabilities: Object.freeze({anonymous: true, datagrams: false, offlineDelivery: false, dht: false}),
    health() { return lost ? 'Degraded' : node.state; },
    async dial(address: Address) {
      if (address?.scheme !== 'tor' || !(address.bytes instanceof Uint8Array) || address.bytes.length !== 65) throw failure();
      const endpoint = OnionEndpoint.fromBytes(address.bytes);
      try { return await node.connect(endpoint.host, endpoint.port); }
      finally { endpoint.free(); }
    },
    /** Preload dial through the opaque address form. Never throws. */
    async warmup(address: Address, ms?: number) {
      try {
        if (address?.scheme !== 'tor' || !(address.bytes instanceof Uint8Array) || address.bytes.length !== 65) return false;
        const endpoint = OnionEndpoint.fromBytes(address.bytes);
        try { return await node.warmup(endpoint.host, endpoint.port, ms); }
        finally { endpoint.free(); }
      } catch { return false; }
    },
    async listen() {
      const listener = await node.listen();
      const endpoint = new OnionEndpoint(listener.host, listener.port);
      const bytes = endpoint.bytes(); endpoint.free();
      return {
        get address() { return {scheme:'tor', bytes:bytes.slice()}; },
        accept() { return listener.accept(); },
        close() { listener.close(); },
      };
    },
    network_changed() { lost = true; node.networkChanged(); },
    stop() { lost = false; node.close(); },
  };
}
