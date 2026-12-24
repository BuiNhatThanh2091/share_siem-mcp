import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import {
  checkCidr,
  checkIndicators,
  checkIps,
  classifyIp,
  closeSharedCache,
  createTiCache,
  evaluateVerdict,
  extractIpsFromText,
  getTiStatus,
  maskSecret,
  normalizeIpInputs,
  resetTiCaches,
  resultsToCsv,
  selectDefaultProviders,
  syncTiFeeds,
  validateCidr
} from './src/threat-intel.mjs';

function jsonRes(body, status = 200, headers = {}) {
  const hdr = new Map(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v)]));
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: k => hdr.get(String(k).toLowerCase()) ?? null },
    text: async () => JSON.stringify(body)
  };
}

test('classifyIp handles public, CGNAT, private, DDN-RVN, IPv6, and invalid', () => {
  assert.equal(classifyIp('100.72.169.236').tiLabel, 'N/A - CGNAT');
  assert.equal(classifyIp('100.115.197.94').isPublic, false);
  assert.equal(classifyIp('192.168.113.82').tiLabel, 'N/A - Private');
  assert.equal(classifyIp('10.0.0.1').scope, 'private');
  assert.equal(classifyIp('127.0.0.1').scope, 'loopback');

  const ddn = classifyIp('21.96.11.157');
  assert.equal(ddn.isPublic, true);
  assert.match(ddn.notes[0], /DDN-RVN/);

  assert.equal(classifyIp('::1').tiLabel, 'N/A - Loopback');
  assert.equal(classifyIp('fe80::1').tiLabel, 'N/A - Link-Local');
  assert.equal(classifyIp('2001:db8::1').tiLabel, 'N/A - Documentation');
  assert.equal(classifyIp('2606:4700:4700::1111').isPublic, true);
  assert.equal(classifyIp('not-an-ip').valid, false);
});

test('extractIpsFromText and normalizeIpInputs deduplicate and exclude cleanly', () => {
  const sample = `
    log1 src=115.76.50.148 dst=192.168.113.82
    log2 src=115.76.50.148 excluded=56.10.31.119
    ver=1.2.3.4.5 invalid=999.1.1.1 v6=2606:4700:4700::1111
  `;
  const extracted = extractIpsFromText(sample);
  assert.deepEqual(extracted, ['115.76.50.148', '192.168.113.82', '56.10.31.119', '2606:4700:4700::1111']);

  const norm = normalizeIpInputs({
    ip: '115.76.50.148',
    ips: ['116.98.244.103', 'bad-ip'],
    text: sample,
    excludeIps: ['56.10.31.119']
  });
  assert.deepEqual(norm.validIps, ['115.76.50.148', '116.98.244.103', '192.168.113.82', '2606:4700:4700::1111']);
  assert.deepEqual(norm.excluded, ['56.10.31.119']);
  assert.deepEqual(norm.invalid, ['bad-ip']);
});

test('maskSecret never exposes full key', () => {
  assert.equal(maskSecret(''), null);
  assert.equal(maskSecret('short'), '*****');
  const masked = maskSecret('abcdef1234567890wxyz');
  assert.equal(masked, 'abcd...wxyz (len=20)');
  assert.ok(!masked.includes('1234567890'));
});

test('checkIps integrates AbuseIPDB + GreyNoise + OTX + VT + IPInfo with cache and skips CGNAT', async () => {
  const cache = createTiCache(':memory:');
  const calls = [];
  const fakeKey = 'TEST_ABUSE_SECRET_KEY_1234567890';
  const fetchImpl = async (url, opts) => {
    calls.push({ url, headers: opts?.headers });
    if (url.startsWith('https://api.abuseipdb.com/api/v2/check?')) {
      assert.equal(opts.headers.Key, fakeKey);
      if (url.includes('116.98.244.103')) {
        return jsonRes({
          data: {
            abuseConfidenceScore: 85,
            totalReports: 42,
            numDistinctUsers: 12,
            lastReportedAt: '2026-12-20T01:00:00+00:00',
            countryCode: 'VN',
            isp: 'VNPT Corp',
            domain: 'vnpt.vn',
            usageType: 'Fixed Line ISP',
            hostnames: ['host.vnpt.vn'],
            isWhitelisted: false,
            isTor: false,
            reports: [{ reportedAt: '2026-12-20T01:00:00+00:00', categories: [16, 21], comment: 'SQLi probe', reporterCountryCode: 'US' }]
          }
        }, 200, { 'X-RateLimit-Limit': '1000', 'X-RateLimit-Remaining': '999' });
      }
      return jsonRes({ data: { abuseConfidenceScore: 0, totalReports: 0, numDistinctUsers: 0, countryCode: 'VN', isp: 'FPT' } });
    }
    if (url.startsWith('https://api.greynoise.io/v3/community/')) {
      if (url.includes('116.98.244.103')) {
        return jsonRes({ ip: '116.98.244.103', noise: false, riot: false, message: 'IP not observed scanning the internet.' }, 404);
      }
      return jsonRes({ ip: '14.191.160.38', noise: false, riot: true, classification: 'benign', name: 'Known Service' });
    }
    if (url.startsWith('https://otx.alienvault.com/api/v1/indicators/')) {
      if (url.includes('14.191.160.38')) {
        return jsonRes({ pulse_info: { count: 1, pulses: [{ id: 'p1', name: 'Botnet List', created: '2026-07-10', tags: ['botnet'] }] } });
      }
      return jsonRes({ pulse_info: { count: 0, pulses: [] } });
    }
    if (url.startsWith('https://ipinfo.io/')) {
      return jsonRes({ country: 'VN', org: 'AS45899 VNPT', city: 'Hanoi' });
    }
    throw new Error(`Unexpected URL: ${url}`);
  };

  try {
    const res1 = await checkIps(
      {
        ips: ['116.98.244.103', '14.191.160.38', '100.72.169.236'],
        providers: ['abuseipdb', 'greynoise', 'otx', 'ipinfo'],
        verbose: true
      },
      { env: { ABUSEIPDB_API_KEY: fakeKey }, fetchImpl, cache }
    );

    assert.equal(res1.stats.publicIps, 2);
    assert.equal(res1.stats.nonPublicIps, 1);
    assert.equal(res1.stats.cacheHits, 0);
    assert.equal(res1.stats.apiCalls, 8);

    const high = res1.results.find(r => r.ip === '116.98.244.103');
    assert.equal(high.tiStatus, 'Malicious / High Abuse');
    assert.equal(high.riskLevel, 'high');
    assert.deepEqual(high.providers.abuseipdb.categories, ['SQL Injection', 'Web App Attack']);
    assert.equal(high.providers.abuseipdb.rateLimit.remaining, '999');
    assert.equal(high.providers.greynoise.statusLabel, 'Not observed');
    assert.equal(high.enrichment.country, 'VN');
    assert.ok(!JSON.stringify(res1).includes(fakeKey));

    const hist = res1.results.find(r => r.ip === '14.191.160.38');
    assert.equal(hist.tiStatus, 'Historical IOC');

    const cgnat = res1.results.find(r => r.ip === '100.72.169.236');
    assert.equal(cgnat.tiStatus, 'N/A - CGNAT');

    // CSV export sanity
    const csv = resultsToCsv(res1.results);
    assert.match(csv, /116\.98\.244\.103/);
    assert.match(csv, /SQL Injection; Web App Attack/);
    assert.match(csv, /N\/A - CGNAT/);

    // Second run hits cache (0 new API calls)
    const callsBefore = calls.length;
    const res2 = await checkIps(
      {
        ips: ['116.98.244.103', '14.191.160.38'],
        providers: ['abuseipdb', 'greynoise', 'otx', 'ipinfo'],
        verbose: true
      },
      { env: { ABUSEIPDB_API_KEY: fakeKey }, fetchImpl, cache }
    );
    assert.equal(calls.length, callsBefore);
    assert.equal(res2.stats.apiCalls, 0);
    assert.equal(res2.stats.cacheHits, 8);
    assert.equal(res2.results[0].providers.abuseipdb.cached, true);
  } finally {
    cache.close();
  }
});

test('checkIps circuit-breaks provider on HTTP 429 or 401 without leaking key', async () => {
  const cache = createTiCache(':memory:');
  const secret = 'SUPER_SECRET_ABUSE_KEY_987654';
  let abuseCalls = 0;
  const fetchImpl = async url => {
    if (url.includes('abuseipdb.com')) {
      abuseCalls++;
      return jsonRes({ errors: [{ detail: `Rejected key ${secret}` }] }, 429);
    }
    return jsonRes({ pulse_info: { count: 0, pulses: [] } });
  };
  try {
    const res = await checkIps(
      { ips: ['1.1.1.1', '8.8.8.8', '9.9.9.9'], providers: ['abuseipdb', 'otx'], concurrency: 1 },
      { env: { ABUSEIPDB_API_KEY: secret }, fetchImpl, cache }
    );
    assert.equal(abuseCalls, 1);
    assert.equal(res.results[0].providers.abuseipdb.errorCode, 'ABUSEIPDB_RATE_LIMITED');
    assert.equal(res.results[1].providers.abuseipdb.skipped, true);
    assert.ok(!JSON.stringify(res).includes(secret));
  } finally {
    cache.close();
  }
});

test('checkCidr validates CIDR and calls AbuseIPDB check-block', async () => {
  assert.equal(validateCidr('bad').valid, false);
  assert.equal(validateCidr('115.76.50.0/33').valid, false);

  const cgnatRes = await checkCidr({ cidr: '100.64.0.0/10' }, { env: {} });
  assert.equal(cgnatRes.classification.tiLabel, 'N/A - CGNAT');

  const res = await checkCidr(
    { cidr: '115.76.50.0/24', maxAgeInDays: 30 },
    {
      env: { ABUSEIPDB_API_KEY: 'KEY_OK_123456' },
      fetchImpl: async url => {
        assert.match(url, /check-block\?network=115\.76\.50\.0%2F24&maxAgeInDays=30/);
        return jsonRes({
          data: {
            networkAddress: '115.76.50.0',
            netmask: '255.255.255.0',
            numPossibleHosts: 254,
            reportedAddress: [{ ipAddress: '115.76.50.148', numReports: 5, abuseConfidenceScore: 25, countryCode: 'VN' }]
          }
        });
      }
    }
  );
  assert.equal(res.abuseipdb.ok, true);
  assert.equal(res.abuseipdb.reportedCount, 1);
  assert.equal(res.abuseipdb.reportedAddresses[0].ipAddress, '115.76.50.148');
});

test('getTiStatus reads dynamic .env file and masks keys', () => {
  const dir = mkdtempSync(join(tmpdir(), 'ti-test-'));
  const envPath = join(dir, '.env');
  const cachePath = join(dir, 'cache.sqlite');
  try {
    writeFileSync(envPath, 'ABUSEIPDB_API_KEY=demo1234567890abcd\n', 'utf8');
    resetTiCaches();
    const status = getTiStatus({ env: {}, envPath, cachePath });
    const abuse = status.providers.find(p => p.id === 'abuseipdb');
    assert.equal(abuse, undefined); // unconfigured key-required providers are hidden from active list
    assert.equal(status.providers.find(p => p.id === 'cleantalk'), undefined);
    assert.equal(status.providers.find(p => p.id === 'threatfox'), undefined);
    assert.equal(status.extraKeys.length, 0);
    const viaProc = getTiStatus({ envPath, cachePath });
    const abuseProc = viaProc.providers.find(p => p.id === 'abuseipdb');
    assert.equal(abuseProc.configured, true);
    assert.equal(abuseProc.keySource, '.env');
    assert.ok(!JSON.stringify(viaProc).includes('demo1234567890abcd'));
  } finally {
    closeSharedCache();
    resetTiCaches();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('evaluateVerdict reports Unverified when no authoritative provider succeeded', () => {
  const v = evaluateVerdict(classifyIp('8.8.4.4'), { abuseipdb: { ok: false, skipped: true } });
  assert.equal(v.tiStatus, 'Unverified');
  assert.equal(v.riskLevel, 'unknown');

  const wl = evaluateVerdict(classifyIp('8.8.8.8'), {
    abuseipdb: { ok: true, abuseConfidenceScore: 0, totalReports: 275, isWhitelisted: true, isTor: false, categories: [] }
  });
  assert.equal(wl.tiStatus, 'Benign / Whitelisted');
  assert.equal(wl.riskLevel, 'info');

  const lowHist = evaluateVerdict(classifyIp('1.2.3.4'), {
    abuseipdb: { ok: true, abuseConfidenceScore: 0, totalReports: 3, isWhitelisted: false, isTor: false, categories: [] }
  });
  assert.equal(lowHist.tiStatus, 'Historical IOC');
  assert.equal(lowHist.riskLevel, 'low_medium');
});

test('MCP stdio exposes ti_status, ti_check_ip, and ti_check_cidr', async () => {
  const client = new Client({ name: 'ti-contract', version: '1' });
  await client.connect(new StdioClientTransport({ command: process.execPath, args: ['src/server.mjs'] }));
  try {
    const { tools } = await client.listTools();
    for (const name of ['ti_status', 'ti_check_ip', 'ti_check_cidr', 'ti_check_indicator', 'ti_sync_feeds']) {
      assert.ok(tools.some(t => t.name === name), `missing ${name}`);
    }
    const statusRes = await client.callTool({ name: 'ti_status', arguments: {} });
    assert.equal(statusRes.isError ?? false, false);
    const parsed = JSON.parse(statusRes.content[0].text);
    assert.ok(parsed.providers.some(p => p.id === 'abuseipdb'));
    assert.ok(parsed.providers.some(p => p.id === 'internetdb'));
    assert.equal(parsed.providers.find(p => p.id === 'virustotal').mode, 'on_demand');
    assert.equal(parsed.providers.find(p => p.id === 'greynoise').mode, 'on_demand');

    const cgnatRes = await client.callTool({ name: 'ti_check_ip', arguments: { ip: '100.72.169.236' } });
    assert.equal(cgnatRes.isError ?? false, false);
    assert.equal(JSON.parse(cgnatRes.content[0].text).results[0].tiStatus, 'N/A - CGNAT');

    const cidrRes = await client.callTool({ name: 'ti_check_cidr', arguments: { cidr: '100.64.0.0/10' } });
    assert.equal(cidrRes.isError ?? false, false);
    assert.equal(JSON.parse(cidrRes.content[0].text).classification.tiLabel, 'N/A - CGNAT');
  } finally {
    await client.close();
  }
});

test('selectDefaultProviders keeps VirusTotal and GreyNoise on-demand by default', () => {
  const def = selectDefaultProviders({ env: { ABUSEIPDB_API_KEY: 'abc', VIRUSTOTAL_API_KEY: 'xyz' } });
  assert.ok(def.includes('abuseipdb'));
  assert.ok(def.includes('internetdb'));
  assert.ok(def.includes('otx'));
  assert.ok(def.includes('ipinfo'));
  assert.ok(!def.includes('virustotal'), 'VT must not auto-run by default');
  assert.ok(!def.includes('greynoise'), 'GreyNoise must not auto-run by default');

  const tight = selectDefaultProviders({ env: { ABUSEIPDB_API_KEY: 'abc', VIRUSTOTAL_API_KEY: 'xyz' }, includeTightProviders: true });
  assert.ok(tight.includes('virustotal'));
  assert.ok(tight.includes('greynoise'));
});

test('persistent cooldown and quota exhaustion prevent hammering APIs', async () => {
  const cache = createTiCache(':memory:');
  try {
    // 429 with Retry-After sets persistent cooldown
    cache.recordOutcome('abuseipdb', {
      status: 429,
      errorCode: 'ABUSEIPDB_RATE_LIMITED',
      message: 'Quota hit',
      headers: { get: k => (String(k).toLowerCase() === 'retry-after' ? '120' : null) }
    });
    const blocked = await cache.acquireSlot('abuseipdb');
    assert.equal(blocked.allowed, false);
    assert.ok(blocked.retryAfterSec >= 100);

    const snap = cache.getQuotaSnapshot();
    assert.equal(snap.abuseipdb.cooldownActive, true);

    cache.clearCooldown('abuseipdb');
    const afterClear = await cache.acquireSlot('abuseipdb');
    assert.equal(afterClear.allowed, true);

    // Tight weekly cap check (perWeek=2 override)
    const s1 = await cache.acquireSlot('greynoise', { policyOverride: { minIntervalMs: 0, perWeek: 2 } });
    const s2 = await cache.acquireSlot('greynoise', { policyOverride: { minIntervalMs: 0, perWeek: 2 } });
    const s3 = await cache.acquireSlot('greynoise', { policyOverride: { minIntervalMs: 0, perWeek: 2 } });
    assert.equal(s1.allowed, true);
    assert.equal(s2.allowed, true);
    assert.equal(s3.allowed, false);
    assert.equal(s3.errorCode, 'TI_QUOTA_EXHAUSTED');
  } finally {
    cache.close();
  }
});

test('checkCidr caches results and guards abuseipdb_block quota', async () => {
  const cache = createTiCache(':memory:');
  let calls = 0;
  try {
    const fetchImpl = async () => {
      calls++;
      return jsonRes({
        data: {
          networkAddress: '115.76.50.0',
          netmask: '255.255.255.0',
          numPossibleHosts: 254,
          reportedAddress: []
        }
      });
    };
    const r1 = await checkCidr({ cidr: '115.76.50.0/24' }, { env: { ABUSEIPDB_API_KEY: 'KEY_OK_123456' }, fetchImpl, cache });
    const r2 = await checkCidr({ cidr: '115.76.50.0/24' }, { env: { ABUSEIPDB_API_KEY: 'KEY_OK_123456' }, fetchImpl, cache });
    assert.equal(calls, 1);
    assert.equal(r1.abuseipdb.cached, false);
    assert.equal(r2.abuseipdb.cached, true);
  } finally {
    cache.close();
  }
});

test('syncTiFeeds + checkIndicators cover CVE, domain/DNS, hash, URL, email', async () => {
  const cache = createTiCache(':memory:');
  const fetchImpl = async (url, opts) => {
    if (url.includes('known_exploited_vulnerabilities.json')) {
      return jsonRes({ catalogVersion: '2026.12', vulnerabilities: [{ cveID: 'CVE-2024-3094', vendorProject: 'XZ', product: 'Utils', vulnerabilityName: 'Backdoor', dateAdded: '2024-03-29', knownRansomwareCampaignUse: 'Unknown' }] });
    }
    if (url.includes('ipblocklist_recommended.json')) {
      return jsonRes([{ ip_address: '198.51.100.55', malware: 'Emotet', status: 'online', port: 443 }]);
    }
    if (url.includes('openphish.com/feed.txt')) {
      return { ok: true, status: 200, headers: { get: () => null }, text: async () => 'http://phish.example/login\n' };
    }
    if (url.includes('lists.blocklist.de/lists/all.txt')) {
      return { ok: true, status: 200, headers: { get: () => null }, text: async () => '203.0.113.77\n' };
    }
    if (url.includes('check.torproject.org/torbulkexitlist')) {
      return { ok: true, status: 200, headers: { get: () => null }, text: async () => '198.51.100.88\n' };
    }
    if (url.includes('api.first.org/data/v1/epss')) {
      return jsonRes({ data: [{ cve: 'CVE-2024-3094', epss: '0.72', percentile: '0.99', date: '2026-12-20' }] });
    }
    if (url.includes('services.nvd.nist.gov')) {
      return jsonRes({ vulnerabilities: [{ cve: { descriptions: [{ lang: 'en', value: 'XZ backdoor' }], metrics: { cvssMetricV31: [{ cvssData: { baseScore: 10.0, baseSeverity: 'CRITICAL', vectorString: 'CVSS:3.1/...' } }] }, weaknesses: [] } }] });
    }
    if (url.includes('hashlookup.circl.lu')) {
      return jsonRes({ 'hashlookup:trust': 100, FileName: 'kernel32.dll', ProductName: 'Windows', source: 'NSRL' });
    }
    if (url.includes('virustotal.com/api/v3/files/')) {
      assert.equal(opts.headers['x-apikey'], 'VT_SECRET_TEST_12345');
      return jsonRes({ data: { attributes: { last_analysis_stats: { malicious: 0, suspicious: 0, harmless: 10, undetected: 60 }, reputation: 12 } } });
    }
    if (url.includes('cloudflare-dns.com/dns-query')) {
      if (url.includes('name=_dmarc.')) {
        return jsonRes({ Status: 0, Answer: [{ type: 16, data: '"v=DMARC1; p=reject;"', TTL: 300 }] });
      }
      if (url.includes('type=TXT')) {
        return jsonRes({ Status: 0, Answer: [{ type: 16, data: '"v=spf1 -all"', TTL: 300 }] });
      }
      return jsonRes({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34', TTL: 300 }] });
    }
    if (url.includes('data.iana.org/rdap/dns.json')) {
      return jsonRes({ services: [[['com', 'example'], ['https://rdap.example.test/']]] });
    }
    if (url.includes('rdap.example.test/domain/')) {
      return jsonRes({ events: [{ eventAction: 'registration', eventDate: '2026-12-20T00:00:00Z' }], status: ['active'] });
    }
    if (url.includes('otx.alienvault.com')) {
      return jsonRes({ pulse_info: { count: 0, pulses: [] } });
    }
    if (url.includes('urlscan.io/api/v1/search/')) {
      return jsonRes({ total: 0, results: [] });
    }
    if (url.includes('api.xposedornot.com')) {
      return jsonRes({ breaches: [['ExampleBreach2024']] });
    }
    if (url.includes('api.stopforumspam.org')) {
      return jsonRes({ success: 1, email: { appears: 0, frequency: 0, confidence: 0 } });
    }
    throw new Error(`Unexpected URL: ${url}`);
  };

  try {
    const sync = await syncTiFeeds({}, { cache, fetchImpl });
    assert.equal(sync.feeds.length, 5);
    assert.ok(sync.feeds.every(f => f.status === 'synced'));

    // CVE hits local CISA KEV + EPSS + NVD
    const cveRes = await checkIndicators({ value: 'CVE-2024-3094' }, { cache, fetchImpl, env: {} });
    assert.equal(cveRes.results[0].type, 'cve');
    assert.equal(cveRes.results[0].providers.cisa_kev.found, true);
    assert.equal(cveRes.results[0].providers.epss.epss, 0.72);
    assert.equal(cveRes.results[0].providers.nvd.cvssScore, 10);
    assert.equal(cveRes.results[0].tiStatus, 'Malicious / Critical');

    // Hash hits CIRCL known-good + on-demand VT (explicit providers to keep unit test offline)
    const hashRes = await checkIndicators(
      { value: 'd41d8cd98f00b204e9800998ecf8427e', providers: ['hashlookup', 'virustotal'] },
      { cache, fetchImpl, env: { VIRUSTOTAL_API_KEY: 'VT_SECRET_TEST_12345' } }
    );
    assert.equal(hashRes.results[0].providers.hashlookup.knownGood, true);
    assert.equal(hashRes.results[0].providers.virustotal.ok, true);
    assert.ok(!JSON.stringify(hashRes).includes('VT_SECRET_TEST_12345'));

    // Domain hits DoH (with SPF/DMARC) + newly-registered RDAP
    const domRes = await checkIndicators({ value: 'new.example' }, { cache, fetchImpl, env: {} });
    assert.equal(domRes.results[0].providers.doh.mailAuth.dmarcPolicy, 'reject');
    assert.equal(domRes.results[0].providers.rdap.newlyRegistered, true);
    assert.equal(domRes.results[0].tiStatus, 'Suspicious / Attention');

    // URL hits local OpenPhish feed
    const urlRes = await checkIndicators({ value: 'http://phish.example/login' }, { cache, fetchImpl, env: {} });
    assert.equal(urlRes.results[0].providers.openphish.found, true);
    assert.equal(urlRes.results[0].tiStatus, 'Malicious / Critical');

    // Email hits XposedOrNot + DoH
    const emailRes = await checkIndicators({ value: 'user@new.example' }, { cache, fetchImpl, env: {} });
    assert.equal(emailRes.results[0].providers.xposedornot.exposed, true);
    assert.equal(emailRes.results[0].providers.xposedornot.breachCount, 1);
  } finally {
    cache.close();
  }
});

test('failover swaps rate-limited IP providers to healthy backups and supports urgent VT rescue', async () => {
  const cache = createTiCache(':memory:');
  const fetchImpl = async url => {
    if (url.includes('abuseipdb.com')) {
      return jsonRes({ errors: [{ detail: 'Rate limit exceeded' }] }, 429);
    }
    if (url.includes('ipinfo.io')) {
      return jsonRes({ error: 'Too many requests' }, 429);
    }
    if (url.includes('api.stopforumspam.org')) {
      return jsonRes({ success: 1, ip: { appears: 1, frequency: 12, confidence: 82.5, country: 'VN' } });
    }
    if (url.includes('stat.ripe.net')) {
      return jsonRes({ data: { asns: ['45899'], prefix: '116.98.0.0/16' } });
    }
    if (url.includes('ipwho.is')) {
      return jsonRes({ success: true, country_code: 'VN', city: 'Hanoi', connection: { asn: 45899, org: 'VNPT Corp', isp: 'VNPT' } });
    }
    if (url.includes('ip-api.com')) {
      return jsonRes({ status: 'success', countryCode: 'VN', city: 'Hanoi', as: 'AS45899 VNPT', isp: 'VNPT', proxy: false, hosting: false });
    }
    if (url.includes('proxycheck.io')) {
      return jsonRes({ status: 'ok', '8.8.4.4': { proxy: 'yes', type: 'VPN', risk: 75, isocode: 'US' } });
    }
    if (url.includes('virustotal.com/api/v3/ip_addresses/')) {
      return jsonRes({ data: { attributes: { last_analysis_stats: { malicious: 4, suspicious: 0, harmless: 1, undetected: 70 }, as_owner: 'VNPT' } } });
    }
    throw new Error(`Unexpected URL: ${url}`);
  };
  try {
    // Non-urgent: abuseipdb -> stopforumspam, ipinfo -> ipwhois (does NOT burn VT)
    const normal = await checkIps(
      { ips: ['116.98.244.103'], providers: ['abuseipdb', 'ipinfo'] },
      { env: { ABUSEIPDB_API_KEY: 'KEY_A_123456', VIRUSTOTAL_API_KEY: 'KEY_VT_123456' }, fetchImpl, cache }
    );
    assert.equal(normal.results[0].providers.stopforumspam.ok, true);
    assert.equal(normal.results[0].providers.stopforumspam.fallbackFor, 'abuseipdb');
    assert.equal(normal.results[0].providers.ipwhois.ok, true);
    assert.equal(normal.results[0].providers.virustotal, undefined);
    assert.match(normal.results[0].enrichment.org, /AS45899/);
    assert.equal(normal.results[0].tiStatus, 'Suspicious / Abuse Reported');
    assert.ok(normal.results[0].fallbacksUsed.some(f => f.from === 'abuseipdb' && f.to === 'stopforumspam'));
    assert.ok(normal.results[0].fallbacksUsed.some(f => f.from === 'ipinfo' && f.to === 'ipwhois'));
    assert.equal(normal.stats.fallbackCalls, 2);

    // Urgent mode when stopforumspam AND proxycheck also fail -> rescues with VirusTotal
    const urgentFetch = async url => {
      if (url.includes('api.stopforumspam.org') || url.includes('proxycheck.io')) return jsonRes({}, 503);
      return fetchImpl(url);
    };
    const urgentRes = await checkIps(
      { ips: ['8.8.4.4'], providers: ['abuseipdb'], urgent: true },
      { env: { ABUSEIPDB_API_KEY: 'KEY_A_123456', VIRUSTOTAL_API_KEY: 'KEY_VT_123456' }, fetchImpl: urgentFetch, cache }
    );
    assert.equal(urgentRes.results[0].providers.virustotal.ok, true);
    assert.equal(urgentRes.results[0].providers.virustotal.fallbackFor, 'abuseipdb');
    assert.equal(urgentRes.results[0].tiStatus, 'Malicious / High Abuse');
  } finally {
    cache.close();
  }
});

test('stale cache fallback serves expired data transparently when provider is on cooldown', async () => {
  const cache = createTiCache(':memory:');
  try {
    const twoDaysAgo = Date.now() - 48 * 3600 * 1000;
    cache.set('abuseipdb', '1.2.3.4|d=90|v=0', { ok: true, provider: 'abuseipdb', abuseConfidenceScore: 70, totalReports: 15, isWhitelisted: false, isTor: false, categories: [] }, 1000, twoDaysAgo);
    cache.recordOutcome('abuseipdb', { status: 429, errorCode: 'ABUSEIPDB_RATE_LIMITED', message: 'Quota hit' });

    let liveCalls = 0;
    const res = await checkIps(
      { ips: ['1.2.3.4'], providers: ['abuseipdb'], allowFallback: false },
      { env: { ABUSEIPDB_API_KEY: 'KEY_A_123456' }, fetchImpl: async () => { liveCalls++; return jsonRes({}, 500); }, cache }
    );
    assert.equal(liveCalls, 0);
    assert.equal(res.results[0].providers.abuseipdb.ok, true);
    assert.equal(res.results[0].providers.abuseipdb.staleFallback, true);
    assert.ok(res.results[0].providers.abuseipdb.staleAgeHours >= 47);
    assert.equal(res.results[0].tiStatus, 'Malicious / High Abuse');
    assert.equal(res.stats.staleFallbacks, 1);
  } finally {
    cache.close();
  }
});

test('checkIndicators automatically fails over when OTX hits 429 on hash', async () => {
  const cache = createTiCache(':memory:');
  const fetchImpl = async url => {
    if (url.includes('otx.alienvault.com')) return jsonRes({}, 429);
    if (url.includes('hashlookup.circl.lu')) {
      return jsonRes({ 'hashlookup:trust': 100, FileName: 'notepad.exe', ProductName: 'Windows', source: 'NSRL' });
    }
    throw new Error(`Unexpected URL: ${url}`);
  };
  try {
    const res = await checkIndicators(
      { value: 'd41d8cd98f00b204e9800998ecf8427e', providers: ['otx'] },
      { cache, fetchImpl, env: {} }
    );
    const fb = res.results[0].fallbacksUsed.find(f => f.from === 'otx');
    assert.ok(fb && ['cymru_mhr', 'hashlookup'].includes(fb.to));
    assert.equal(res.results[0].providers[fb.to].ok, true);
    assert.equal(res.results[0].providers[fb.to].fallbackFor, 'otx');
  } finally {
    cache.close();
  }
});
