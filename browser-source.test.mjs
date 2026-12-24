import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:net';
import {randomBytes} from 'node:crypto';
import {setTimeout as delay} from 'node:timers/promises';
import {
  DEFAULT_ELASTIC_SPACE_URL,
  DEFAULT_QRADAR_ORIGIN,
  applyAutoExtensionDefaults,
  attachFallbackMeta,
  createBrowserSourceResolver,
  isExtensionUnusableError,
  shouldSkipExtensionProbe,
  supportsAutoCdpFallback
} from './src/browser-source.mjs';

test('only pre-dispatch transport failures count as extension unusable', () => {
  for (const code of [
    'EDGE_EXTENSION_PAIRING_REQUIRED',
    'EDGE_EXTENSION_NOT_CONNECTED',
    'EDGE_EXTENSION_BRIDGE_PORT_UNAVAILABLE',
    'EDGE_EXTENSION_OWNER_UNVERIFIED'
  ]) {
    assert.equal(isExtensionUnusableError(Error(code)), true, code);
  }
  for (const code of [
    'EDGE_EXTENSION_LOGIN_REQUIRED',
    'EDGE_EXTENSION_SITE_PERMISSION_REQUIRED',
    'EDGE_EXTENSION_TAB_REQUIRED',
    'EDGE_EXTENSION_TAB_UNAVAILABLE',
    'EDGE_EXTENSION_BRIDGE_RESULT_TIMEOUT',
    'EDGE_EXTENSION_DISPATCH_UNCERTAIN',
    'EDGE_EXTENSION_API_WORKER_TIMEOUT',
    'EDGE_EXTENSION_ELASTIC_API_RELOAD_REQUIRED',
    'EDGE_EXTENSION_VERSION_REQUIRED',
    'EDGE_EXTENSION_REQUEST_UNSUPPORTED',
    'EDGE_EXTENSION_TARGET_REQUIRED',
    'elk_HTTP_400'
  ]) {
    assert.equal(isExtensionUnusableError(Error(code)), false, code);
  }
});

test('supportsAutoCdpFallback protects extension-only tools and explicit qradarOrigin tenants', () => {
  assert.equal(supportsAutoCdpFallback('qradar_close_offense', {}), false);
  assert.equal(supportsAutoCdpFallback('thehive_merge_alerts', {}), false);
  assert.equal(supportsAutoCdpFallback('soc_hsp_case', {}), false);
  assert.equal(supportsAutoCdpFallback('siem_qradar', {operation: 'close_probe'}), false);
  assert.equal(supportsAutoCdpFallback('siem_qradar', {operation: 'offenses', qradarOrigin: 'https://qradar-vdsc.your-domain.example.com'}), false);
  assert.equal(supportsAutoCdpFallback('qradar_aql', {qradarOrigin: 'https://qradar-vdsc.your-domain.example.com'}), false);
  assert.equal(supportsAutoCdpFallback('siem_trace', {platform: 'qradar', qradarOrigin: 'https://qradar-vdsc.your-domain.example.com'}), false);
  assert.equal(supportsAutoCdpFallback('siem_mode_a', {platform: 'qradar', qradarOrigin: 'https://qradar-vdsc.your-domain.example.com'}), false);
  assert.equal(supportsAutoCdpFallback('thehive_search', {scope: 'alerts_search'}), false);
  assert.equal(supportsAutoCdpFallback('soc_hsp_backlog', {scope: 'alerts_api'}), false);

  assert.equal(supportsAutoCdpFallback('siem_qradar', {operation: 'offenses'}), true);
  assert.equal(supportsAutoCdpFallback('siem_elastic', {operation: 'views'}), true);
  assert.equal(supportsAutoCdpFallback('siem_trace', {platform: 'elastic'}), true);
  assert.equal(supportsAutoCdpFallback('siem_mode_a', {platform: 'qradar'}), true);
  assert.equal(supportsAutoCdpFallback('thehive_search', {}), true);
  assert.equal(supportsAutoCdpFallback('thehive_search', {scope: 'cases'}), true);
  assert.equal(supportsAutoCdpFallback('soc_hsp_backlog', {}), true);
  assert.equal(supportsAutoCdpFallback('soc_hsp_backlog', {scope: 'board'}), true);
});

test('shouldSkipExtensionProbe skips non-begin steps, non-browser traces and REST token paths', () => {
  assert.equal(shouldSkipExtensionProbe('siem_mode_a', {step: 'status'}), true);
  assert.equal(shouldSkipExtensionProbe('siem_mode_a', {step: 'begin'}), false);
  assert.equal(shouldSkipExtensionProbe('xsiam_mode_a', {step: 'list'}), true);
  assert.equal(shouldSkipExtensionProbe('thehive_investigate', {step: 'guide'}), true);
  assert.equal(shouldSkipExtensionProbe('siem_trace', {platform: 'xsiam'}), true);
  assert.equal(shouldSkipExtensionProbe('siem_trace', {platform: 'crowdstrike'}), true);
  assert.equal(shouldSkipExtensionProbe('siem_trace', {platform: 'elastic'}), false);
  assert.equal(shouldSkipExtensionProbe('siem_qradar', {}, {QRADAR_SEC: 'tok'}), true);
  assert.equal(shouldSkipExtensionProbe('siem_qradar', {qradarOrigin: 'https://qradar-vdsc.your-domain.example.com'}, {QRADAR_SEC: 'tok'}), false);
  assert.equal(shouldSkipExtensionProbe('siem_elastic', {}, {ELASTIC_API_KEY: 'tok'}), true);
  assert.equal(shouldSkipExtensionProbe('siem_elastic', {spaceUrl: 'https://ssd.your-domain.example.com'}, {ELASTIC_API_KEY: 'tok'}), false);
});

test('applyAutoExtensionDefaults supplies default AEON/BMS only when omitted', () => {
  assert.equal(applyAutoExtensionDefaults('siem_qradar', {operation: 'offenses'}).qradarOrigin, DEFAULT_QRADAR_ORIGIN);
  assert.equal(
    applyAutoExtensionDefaults('siem_qradar', {operation: 'offenses', qradarOrigin: 'https://qradar-vdsc.your-domain.example.com'}).qradarOrigin,
    'https://qradar-vdsc.your-domain.example.com'
  );
  assert.equal(applyAutoExtensionDefaults('siem_elastic', {operation: 'views'}).spaceUrl, DEFAULT_ELASTIC_SPACE_URL);
  assert.equal(applyAutoExtensionDefaults('siem_trace', {platform: 'elastic'}).spaceUrl, DEFAULT_ELASTIC_SPACE_URL);
  assert.equal(applyAutoExtensionDefaults('siem_trace', {platform: 'qradar'}).qradarOrigin, DEFAULT_QRADAR_ORIGIN);
  assert.equal(applyAutoExtensionDefaults('siem_trace', {platform: 'xsiam'}).spaceUrl, undefined);
});

test('resolver prefers extension, coalesces probes, caches unusable state, and never falls back on non-transport errors', async () => {
  let t = 1000;
  let probes = 0;
  let mode = 'ok';
  let active = false;
  let token = true;
  const resolver = createBrowserSourceResolver({
    now: () => t,
    negativeTtlMs: 15000,
    isRecentlyActive: () => active,
    hasToken: () => token,
    probe: async () => {
      probes++;
      await delay(10);
      if (mode === 'offline') throw Error('EDGE_EXTENSION_NOT_CONNECTED');
      if (mode === 'login') throw Error('EDGE_EXTENSION_LOGIN_REQUIRED');
      return {ok: true};
    }
  });

  // Coalesce concurrent probes
  const [a, b] = await Promise.all([resolver.resolve(), resolver.resolve()]);
  assert.equal(a.browserSource, 'edge_extension');
  assert.equal(b.browserSource, 'edge_extension');
  assert.equal(probes, 1);

  // Skip probe when worker polled recently
  active = true;
  assert.equal((await resolver.resolve()).browserSource, 'edge_extension');
  assert.equal(probes, 1);

  // Non-transport error still keeps extension
  active = false;
  mode = 'login';
  const loginRes = await resolver.resolve();
  assert.equal(loginRes.browserSource, 'edge_extension');
  assert.equal(probes, 2);

  // Unusable error falls back to cdp and caches negative result
  mode = 'offline';
  const off1 = await resolver.resolve();
  assert.equal(off1.browserSource, 'cdp');
  assert.equal(off1.fallbackFrom, 'edge_extension');
  assert.equal(off1.fallbackReason, 'EDGE_EXTENSION_NOT_CONNECTED');
  assert.equal(probes, 3);

  const off2 = await resolver.resolve();
  assert.equal(off2.browserSource, 'cdp');
  assert.equal(probes, 3);

  // forceProbe bypasses negative cache and recovers
  mode = 'ok';
  const forced = await resolver.resolve({forceProbe: true});
  assert.equal(forced.browserSource, 'edge_extension');
  assert.equal(probes, 4);

  // Missing token falls back immediately without probing
  token = false;
  const noTok = await resolver.resolve();
  assert.equal(noTok.browserSource, 'cdp');
  assert.equal(noTok.fallbackReason, 'EDGE_EXTENSION_PAIRING_REQUIRED');
  assert.equal(probes, 4);

  // Metadata attached cleanly on objects, not arrays
  assert.deepEqual(attachFallbackMeta({tabs: 1}, off1), {
    tabs: 1,
    browserSourceFallback: {from: 'edge_extension', to: 'cdp', reason: 'EDGE_EXTENSION_NOT_CONNECTED'}
  });
  assert.deepEqual(attachFallbackMeta([1, 2], off1), [1, 2]);
});

test('extension-bridge pickup timeout rejects fast when offline, removes job, and ignores in-flight busy worker', async () => {
  const probe = createServer();
  await new Promise(r => probe.listen(0, '127.0.0.1', r));
  const port = probe.address().port;
  await new Promise(r => probe.close(r));
  process.env.SIEM_FIXTURE_BRIDGE_PORT = String(port);
  process.env.SIEM_FIXTURE_TIMEOUT = '5000';
  const token = process.env.SIEM_EXTENSION_TOKEN = randomBytes(32).toString('hex');
  const {extensionCommand, isExtensionRecentlyActive, withExtensionPickupTimeout} = await import('./src/extension-bridge.mjs?pickup');
  const post = (path, body) => fetch('http://127.0.0.1:' + port + path, {method: 'POST', headers: {authorization: 'Bearer ' + token}, body});

  // 1) Offline: rejects fast (~120ms) with EDGE_EXTENSION_NOT_CONNECTED and leaves queue empty
  const t0 = Date.now();
  await assert.rejects(
    withExtensionPickupTimeout(120, () => extensionCommand({operation: 'session_status'})),
    /EDGE_EXTENSION_NOT_CONNECTED/
  );
  assert.ok(Date.now() - t0 < 1500);
  assert.equal((await post('/next')).status, 204);
  assert.equal(isExtensionRecentlyActive(), true);

  // 2) Busy worker: Job A picked up; Job B with short pickup timeout does NOT fail while Job A is in flight
  const jobA = extensionCommand({operation: 'slow_a'});
  await delay(30);
  const pickedA = await (await post('/next')).json();
  assert.equal(pickedA.operation, 'slow_a');
  const jobB = withExtensionPickupTimeout(80, () => extensionCommand({operation: 'queued_b'}));
  await delay(150);
  assert.equal((await post('/result/' + pickedA.id, JSON.stringify({ok: true, value: 'A'}))).status, 204);
  assert.equal(await jobA, 'A');
  const pickedB = await (await post('/next')).json();
  assert.equal(pickedB.operation, 'queued_b');
  assert.equal((await post('/result/' + pickedB.id, JSON.stringify({ok: true, value: 'B'}))).status, 204);
  assert.equal(await jobB, 'B');
});
