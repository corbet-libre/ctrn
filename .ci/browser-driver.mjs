// Run the real browser Arti/onion fixture using generated, pinned artifacts.
// No npm packages, browser downloads, persistent browser profiles or services.
import { createServer } from 'node:https';
import { createServer as createTcpServer } from 'node:net';
import { readFile, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import { resolve, join, extname, sep } from 'node:path';

const root = resolve(process.cwd());
const artifact = process.env.BROWSER_EVIDENCE;
const binary = process.env.BROWSER_BIN;
const torDist = resolve(process.env.TORJS_DIST ?? '');
const fixturePath = process.env.TOR_FIXTURE_JSON;
if (!process.env.TORJS_DIST || !fixturePath || !process.env.FERRY_BROWSER) throw new Error('fixture paths required');
const fixture = JSON.parse(await readFile(fixturePath, 'utf8'));
const network = fixture.testOnly === false ? 'public' : 'private';
const contractDeadlineMs = network === 'public' ? 1_500_000 : 900_000;
if (!binary || !artifact) throw new Error('BROWSER_BIN and BROWSER_EVIDENCE are required');
let canaryConnections = 0;
const canary = createTcpServer(socket => {
  canaryConnections += 1;
  socket.destroy();
});
canary.listen(0, '127.0.0.1');
await once(canary, 'listening');
const canaryTarget = `127.0.0.1:${canary.address().port}`;
const mime = { '.mjs': 'text/javascript', '.js': 'text/javascript', '.wasm': 'application/wasm' };
const server = createServer({key: await readFile(process.env.HTTPS_KEY), cert: await readFile(process.env.HTTPS_CERT)}, async (request, response) => {
  try {
    const pathname = new URL(request.url, 'http://localhost').pathname;
    if (pathname === '/fixture.json') {
      response.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      response.end(JSON.stringify({ ...fixture, nonRelayCanary: canaryTarget })); return;
    }
    if (pathname === '/__canary') {
      response.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      response.end(JSON.stringify({ connections: canaryConnections })); return;
    }
    if (pathname.startsWith('/ferry/')) {
      const base = resolve(process.env.FERRY_BROWSER);
      const file = resolve(base, '.' + decodeURIComponent(pathname.slice('/ferry'.length)));
      if (!file.startsWith(base + sep) || !mime[extname(file)]) { response.writeHead(404).end(); return; }
      response.writeHead(200, { 'content-type': mime[extname(file)], 'cache-control': 'no-store' });
      response.end(await readFile(file)); return;
    }
    if (pathname.startsWith('/torjs/')) {
      const file = resolve(torDist, '.' + decodeURIComponent(pathname.slice('/torjs'.length)));
      if (!file.startsWith(torDist + sep) || !mime[extname(file)]) { response.writeHead(404).end(); return; }
      response.writeHead(200, { 'content-type': mime[extname(file)], 'cache-control': 'no-store' });
      response.end(await readFile(file)); return;
    }
    if (pathname === '/') {
      response.writeHead(200, { 'Content-Type': 'text/html', 'Cache-Control': 'no-store' });
      response.end('<!doctype html><meta charset="utf-8"><title>ctrn browser contract</title>');
      return;
    }
    const file = resolve(root, '.' + decodeURIComponent(pathname));
    if (!file.startsWith(root + sep) || !mime[extname(file)]) {
      response.writeHead(404).end(); return;
    }
    const bytes = await readFile(file);
    response.writeHead(200, { 'Content-Type': mime[extname(file)], 'Cache-Control': 'no-store' });
    response.end(bytes);
  } catch { response.writeHead(404).end(); }
});
server.listen(0, '127.0.0.1');
await once(server, 'listening');
const origin = `https://127.0.0.1:${server.address().port}`;
const profile = await mkdtemp(join(tmpdir(), 'cmsg-browser-test-'));
let browser;
let browserClosed;
let socket;
let stderr = '';
let browserMetadata;
let nextId = 1;
const pending = new Map();
const forbiddenRequests = [];
const brokerEndpoints = new Set(fixture.snowflake === true
  ? ['https://snowflake-broker.torproject.net/client', 'https://1098762253.rsc.cdn77.org/client'] : []);
let brokerRequests = 0;
const loaded = new Set();
let deadline;

async function command(method, params = {}) {
  const id = nextId++;
  const result = new Promise((resolve, reject) => pending.set(id, { resolve, reject }));
  socket.send(JSON.stringify({ id, method, params }));
  return result;
}

try {
  browser = spawn(binary, [
    '--headless', '--ignore-certificate-errors', '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage',
    '--disable-background-networking', '--disable-component-update', '--no-first-run',
    '--no-default-browser-check', '--disable-extensions', '--remote-debugging-address=127.0.0.1',
    '--remote-debugging-port=0', `--user-data-dir=${profile}`, `--disk-cache-dir=${join(profile, 'cache')}`, 'about:blank',
  ], { stdio: ['ignore', 'ignore', 'pipe'] });
  browserClosed = new Promise(resolve => browser.once('close', resolve));
  let launchError;
  browser.on('error', error => { launchError = error; });
  browser.stderr.on('data', bytes => { stderr = (stderr + bytes.toString()).slice(-8000); });
  let port;
  for (let attempt = 0; attempt < 300; attempt++) {
    if (launchError) throw launchError;
    if (browser.exitCode !== null) throw new Error(`Chromium exited: ${stderr}`);
    try { port = Number((await readFile(join(profile, 'DevToolsActivePort'), 'utf8')).split('\n')[0]); break; }
    catch { await new Promise(resolve => setTimeout(resolve, 100)); }
  }
  if (!port) throw new Error(`Chromium did not expose its test interface: ${stderr}`);
  const metadata = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json();
  browserMetadata = metadata;
  const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
  const page = targets.find(target => target.type === 'page');
  if (!page) throw new Error('Chromium has no test page');
  socket = new WebSocket(page.webSocketDebuggerUrl);
  await once(socket, 'open');
  socket.addEventListener('message', event => {
    const message = JSON.parse(event.data);
    if (message.id) {
      const waiting = pending.get(message.id);
      if (waiting) {
        pending.delete(message.id);
        if (message.error) waiting.reject(new Error(JSON.stringify(message.error)));
        else waiting.resolve(message.result);
      }
    } else if (message.method === 'Page.lifecycleEvent' && message.params.name === 'load') {
      loaded.add(message.params.loaderId);
    } else if (message.method === 'Fetch.requestPaused') {
      const { requestId, request } = message.params;
      if (request.url.startsWith(origin + '/')) {
        command('Fetch.continueRequest', { requestId }).catch(() => {});
      } else if (request.method === 'POST' && brokerEndpoints.has(request.url)) {
        // Snowflake rendezvous with the Tor Project broker: the only external
        // HTTP the public Snowflake contract allows.
        brokerRequests += 1;
        command('Fetch.continueRequest', { requestId }).catch(() => {});
      } else {
        forbiddenRequests.push(request.url);
        command('Fetch.failRequest', { requestId, errorReason: 'BlockedByClient' }).catch(() => {});
      }
    }
  });
  await command('Page.enable');
  await command('Page.setLifecycleEventsEnabled', { enabled: true });
  await command('Runtime.enable');
  await command('Fetch.enable', { patterns: [{ urlPattern: '*' }] });
  const navigation = await command('Page.navigate', { url: origin });
  if (navigation.errorText || !navigation.loaderId) throw new Error('Browser navigation failed');
  for (let attempt = 0; attempt < 300 && !loaded.has(navigation.loaderId); attempt++) {
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  if (!loaded.has(navigation.loaderId)) throw new Error('Browser navigation deadline exceeded');
  // Evaluation waits for the current page's document before importing fixtures.
  const running = command('Runtime.evaluate', {
    expression: "(async () => { while (document.readyState === 'loading') await new Promise(r => setTimeout(r, 10)); return await (await import('/.ci/browser-contract.mjs')).runTorRuntimeContract(); })()",
    awaitPromise: true, returnByValue: true,
  });
  const result = await Promise.race([running, new Promise((_, reject) => {
    deadline = setTimeout(() => reject(new Error('Browser contract deadline exceeded')), contractDeadlineMs);
  })]);
  if (result.exceptionDetails) throw new Error(JSON.stringify(result.exceptionDetails));
  if (!result.result || !('value' in result.result)) throw new Error('Browser contract returned no evidence');
  if (forbiddenRequests.length) throw new Error(`Unexpected external requests: ${JSON.stringify(forbiddenRequests)}`);
  if (canaryConnections !== 0) throw new Error('Non-relay canary received a TCP connection');
  if (fixture.snowflake === true && brokerRequests === 0) throw new Error('Snowflake contract made no broker request');
  const evidence = { source: process.env.CI_COMMIT_SHA, network, browser: metadata.Browser,
    runtime: process.version, https: true, contract: result.result.value, nonRelayCanaryConnections: canaryConnections,
    unexpectedExternalRequests: forbiddenRequests, snowflakeBrokerRequests: brokerRequests };
  await writeFile(artifact, JSON.stringify(evidence, null, 2) + '\n');
  process.stdout.write(JSON.stringify(evidence) + '\n');
} catch (error) {
  let progress = null;
  let traceTimer;
  try {
    if (socket?.readyState === WebSocket.OPEN) {
      const result = await Promise.race([
        command('Runtime.evaluate', { expression: 'globalThis.__ctrnTorRuntime ?? null', returnByValue: true }),
        new Promise((_, reject) => { traceTimer = setTimeout(() => reject(new Error('diagnostic deadline')), 2000); }),
      ]);
      progress = result.result?.value ?? null;
    }
  } catch {} finally { clearTimeout(traceTimer); }
  await writeFile(artifact + '.failure.json', JSON.stringify({
    source: process.env.CI_COMMIT_SHA, network, testNetworkOnly: network === 'private',
    browser: browserMetadata?.Browser, runtime: process.version, progress,
    nonRelayCanaryConnections: canaryConnections,
    snowflakeBrokerRequests: brokerRequests,
    failure: network === 'private' ? String(error).slice(0, 8192) : 'Public browser contract failed',
    chromiumStderr: network === 'private' ? stderr.slice(-8000) : undefined,
    unexpectedExternalRequests: network === 'private'
      ? forbiddenRequests.slice(0, 16).map(url => url.slice(0, 512)) : forbiddenRequests.length,
  }, null, 2) + '\n');
  throw error;
} finally {
  clearTimeout(deadline);
  socket?.close();
  if (browser?.pid && browser.exitCode === null && browser.signalCode === null) {
    browser.kill('SIGTERM');
    const force = setTimeout(() => browser.kill('SIGKILL'), 5000);
    await browserClosed;
    clearTimeout(force);
  }
  await browserClosed;
  server.closeAllConnections();
  await new Promise(resolve => server.close(resolve));
  await new Promise(resolve => canary.close(resolve));
  await rm(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
}
