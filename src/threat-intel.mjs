import { DatabaseSync } from 'node:sqlite';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, statSync } from 'node:fs';
import { isIP } from 'node:net';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { attachLimiterAndFeeds, DEFAULT_TTLS } from './ti-limiter.mjs';
import {
  detectIndicatorType,
  INDICATOR_TYPES,
  queryCrtSh,
  queryCymruMhr,
  queryDoh,
  queryEpss,
  queryHashlookup,
  queryInternetDb,
  queryIpApiCom,
  queryIpWhois,
  queryMalwareBazaar,
  queryNvd,
  queryOtxIndicator,
  queryProxyCheck,
  queryRdap,
  queryRipeStat,
  queryStopForumSpam,
  queryThreatFox,
  queryUrlhaus,
  queryUrlscanSearch,
  queryVirusTotalIndicator,
  queryXposedOrNot,
  safeFetch,
  STATIC_FEED_IDS,
  syncStaticFeeds
} from './ti-indicators.mjs';

const MODULE_DIR = dirname(fileURLToPath(import.meta.url));
export const SIEM_MCP_ROOT = resolve(MODULE_DIR, '..');
export const DEFAULT_ENV_PATH = resolve(SIEM_MCP_ROOT, '.env');
export const DEFAULT_CACHE_PATH = resolve(SIEM_MCP_ROOT, 'data', 'ti-cache.sqlite');

export const DEFAULT_TTL_MS = DEFAULT_TTLS.ip_reputation;
export const DEFAULT_TIMEOUT_MS = 15000;
export const MAX_BATCH_IPS = 500;
export const MAX_BATCH_INDICATORS = 50;
export const DEFAULT_CONCURRENCY = 3;

export { INDICATOR_TYPES, STATIC_FEED_IDS };

// IP-focused providers accepted by ti_check_ip.
export const PROVIDER_SPECS = Object.freeze({
  abuseipdb: {
    id: 'abuseipdb',
    label: 'AbuseIPDB',
    envKey: 'ABUSEIPDB_API_KEY',
    keyRequired: true,
    onDemand: false,
    defaultEnabled: true,
    category: 'reputation',
    ttlMs: DEFAULT_TTLS.ip_reputation,
    docsUrl: 'https://docs.abuseipdb.com/'
  },
  internetdb: {
    id: 'internetdb',
    label: 'Shodan InternetDB',
    envKey: null,
    keyRequired: false,
    onDemand: false,
    defaultEnabled: true,
    category: 'exposure',
    ttlMs: DEFAULT_TTLS.ip_enrichment,
    docsUrl: 'https://internetdb.shodan.io/'
  },
  otx: {
    id: 'otx',
    label: 'AlienVault OTX',
    envKey: 'OTX_API_KEY',
    keyRequired: false,
    onDemand: false,
    defaultEnabled: true,
    category: 'ioc',
    ttlMs: DEFAULT_TTLS.ip_reputation,
    docsUrl: 'https://otx.alienvault.com/api'
  },
  ipinfo: {
    id: 'ipinfo',
    label: 'IPInfo (Lite when token set)',
    envKey: 'IPINFO_TOKEN',
    keyRequired: false,
    onDemand: false,
    defaultEnabled: true,
    category: 'enrichment',
    ttlMs: DEFAULT_TTLS.ip_enrichment,
    docsUrl: 'https://ipinfo.io/developers'
  },
  greynoise: {
    id: 'greynoise',
    label: 'GreyNoise Community (on-demand, 45/wk safe cap)',
    envKey: 'GREYNOISE_API_KEY',
    keyRequired: false,
    onDemand: true,
    defaultEnabled: false,
    category: 'scanner',
    ttlMs: DEFAULT_TTLS.ip_reputation,
    docsUrl: 'https://docs.greynoise.io/docs/using-the-greynoise-community-api'
  },
  virustotal: {
    id: 'virustotal',
    label: 'VirusTotal (on-demand, 4/min & 450/day safe cap)',
    envKey: 'VIRUSTOTAL_API_KEY',
    keyRequired: true,
    onDemand: true,
    defaultEnabled: false,
    category: 'reputation',
    ttlMs: DEFAULT_TTLS.ip_reputation,
    docsUrl: 'https://docs.virustotal.com/reference/ip-info'
  },
  cleantalk: {
    id: 'cleantalk',
    label: 'CleanTalk',
    envKey: 'CLEANTALK_API_KEY',
    keyRequired: true,
    onDemand: false,
    defaultEnabled: false,
    category: 'spam',
    ttlMs: DEFAULT_TTLS.ip_reputation,
    docsUrl: 'https://cleantalk.org/help/api-spam-check'
  },
  stopforumspam: {
    id: 'stopforumspam',
    label: 'StopForumSpam',
    envKey: null,
    keyRequired: false,
    onDemand: false,
    defaultEnabled: false,
    category: 'spam',
    ttlMs: DEFAULT_TTLS.ip_reputation,
    docsUrl: 'https://www.stopforumspam.com/usage'
  },
  ripestat: {
    id: 'ripestat',
    label: 'RIPEstat Network Info',
    envKey: null,
    keyRequired: false,
    onDemand: false,
    defaultEnabled: false,
    category: 'enrichment',
    ttlMs: DEFAULT_TTLS.ip_enrichment,
    docsUrl: 'https://stat.ripe.net/docs/02.data-api/'
  },
  ipwhois: {
    id: 'ipwhois',
    label: 'ipwho.is (0-key HTTPS Geo/ASN, 900/day safe)',
    envKey: null,
    keyRequired: false,
    onDemand: false,
    defaultEnabled: false,
    category: 'enrichment',
    ttlMs: DEFAULT_TTLS.ip_enrichment,
    docsUrl: 'https://ipwhois.io/documentation'
  },
  ipapi_com: {
    id: 'ipapi_com',
    label: 'ip-api.com (0-key Geo/ISP/Proxy/Hosting, 14/min safe)',
    envKey: null,
    keyRequired: false,
    onDemand: false,
    defaultEnabled: false,
    category: 'enrichment',
    ttlMs: DEFAULT_TTLS.ip_enrichment,
    docsUrl: 'https://ip-api.com/docs/api:json'
  },
  proxycheck: {
    id: 'proxycheck',
    label: 'proxycheck.io (0-key VPN/Proxy/Tor/Risk, 90/day safe)',
    envKey: null,
    keyRequired: false,
    onDemand: false,
    defaultEnabled: false,
    category: 'reputation',
    ttlMs: DEFAULT_TTLS.ip_reputation,
    docsUrl: 'https://proxycheck.io/api/'
  },
  threatfox: {
    id: 'threatfox',
    label: 'abuse.ch ThreatFox',
    envKey: 'ABUSECH_AUTH_KEY',
    keyRequired: true,
    onDemand: false,
    defaultEnabled: false,
    category: 'ioc',
    ttlMs: DEFAULT_TTLS.ip_reputation,
    docsUrl: 'https://threatfox.abuse.ch/api/'
  }
});

// Additional API keys used by non-IP indicators (ti_check_indicator).
export const EXTRA_KEY_SPECS = Object.freeze({
  abusech: { id: 'abusech', label: 'abuse.ch (ThreatFox / URLhaus / MalwareBazaar)', envKey: 'ABUSECH_AUTH_KEY', keyRequired: true, docsUrl: 'https://auth.abuse.ch/' },
  urlscan: { id: 'urlscan', label: 'urlscan.io (optional higher quota)', envKey: 'URLSCAN_API_KEY', keyRequired: false, docsUrl: 'https://urlscan.io/docs/api/' },
  nvd: { id: 'nvd', label: 'NIST NVD 2.0 (optional 50 req/30s)', envKey: 'NVD_API_KEY', keyRequired: false, docsUrl: 'https://nvd.nist.gov/developers/request-an-api-key' }
});

export const ALL_PROVIDER_IDS = Object.freeze(Object.keys(PROVIDER_SPECS));

export const INDICATOR_PROVIDER_IDS = Object.freeze([
  'doh', 'rdap', 'crtsh', 'otx', 'urlscan', 'urlhaus', 'threatfox',
  'hashlookup', 'cymru_mhr', 'malwarebazaar', 'virustotal', 'epss', 'nvd', 'xposedornot', 'stopforumspam'
]);

export const ABUSEIPDB_CATEGORIES = Object.freeze({
  1: 'DNS Compromise',
  2: 'DNS Poisoning',
  3: 'Fraud Orders',
  4: 'DDoS Attack',
  5: 'FTP Brute-Force',
  6: 'Ping of Death',
  7: 'Phishing',
  8: 'Fraud VoIP',
  9: 'Open Proxy',
  10: 'Web Spam',
  11: 'Email Spam',
  12: 'Blog Spam',
  13: 'VPN IP',
  14: 'Port Scan',
  15: 'Hacking',
  16: 'SQL Injection',
  17: 'Spoofing',
  18: 'Brute-Force',
  19: 'Bad Web Bot',
  20: 'Exploited Host',
  21: 'Web App Attack',
  22: 'SSH',
  23: 'IoT Targeted'
});

let envFileCache = { path: '', mtimeMs: -1, values: {} };
const registryCache = new Map();

function parseDotEnv(content) {
  const result = {};
  for (const rawLine of String(content || '').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
    let val = line.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    result[key] = val;
  }
  return result;
}

function readDotEnv(envPath = DEFAULT_ENV_PATH) {
  if (!existsSync(envPath)) return {};
  try {
    const mtimeMs = statSync(envPath).mtimeMs;
    if (envFileCache.path === envPath && envFileCache.mtimeMs === mtimeMs) {
      return envFileCache.values;
    }
    const values = parseDotEnv(readFileSync(envPath, 'utf8'));
    envFileCache = { path: envPath, mtimeMs, values };
    return values;
  } catch {
    return {};
  }
}

function readWindowsUserEnv(keyName) {
  if (process.platform !== 'win32') return '';
  if (registryCache.has(keyName)) return registryCache.get(keyName);
  try {
    const out = execFileSync('reg.exe', ['query', 'HKCU\\Environment', '/v', keyName], {
      encoding: 'utf8',
      timeout: 3000,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'ignore']
    });
    const re = new RegExp(`^\\s*${keyName}\\s+REG_(?:SZ|EXPAND_SZ)\\s+(.+)$`, 'mi');
    const match = out.match(re);
    const value = match ? match[1].trim() : '';
    registryCache.set(keyName, value);
    return value;
  } catch {
    registryCache.set(keyName, '');
    return '';
  }
}

export function resetTiCaches() {
  envFileCache = { path: '', mtimeMs: -1, values: {} };
  registryCache.clear();
}

export function maskSecret(secret) {
  const s = String(secret || '').trim();
  if (!s) return null;
  if (s.length <= 8) return `${'*'.repeat(Math.max(4, s.length))}`;
  return `${s.slice(0, 4)}...${s.slice(-4)} (len=${s.length})`;
}

export function resolveEnvKey(keyName, { env = process.env, envPath = DEFAULT_ENV_PATH } = {}) {
  if (!keyName) return { value: '', source: null };
  const direct = String(env[keyName] ?? '').trim();
  if (direct) return { value: direct, source: 'env' };
  if (env === process.env) {
    const dotEnv = readDotEnv(envPath);
    const fromFile = String(dotEnv[keyName] ?? '').trim();
    if (fromFile) return { value: fromFile, source: '.env' };
    const fromReg = readWindowsUserEnv(keyName);
    if (fromReg) return { value: fromReg, source: 'registry' };
  }
  return { value: '', source: null };
}

export function resolveProviderKey(providerId, options = {}) {
  const spec = PROVIDER_SPECS[providerId] || EXTRA_KEY_SPECS[providerId];
  if (!spec || !spec.envKey) return { value: '', source: null };
  return resolveEnvKey(spec.envKey, options);
}

function ipv4ToInt(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
}

function inCidr4(ipInt, baseIp, prefix) {
  const baseInt = ipv4ToInt(baseIp);
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}

const IPV4_SPECIAL_RANGES = [
  ['0.0.0.0', 8, 'reserved', 'N/A - Reserved', 'This host on this network (RFC 1122)'],
  ['10.0.0.0', 8, 'private', 'N/A - Private', 'RFC 1918 Private'],
  ['100.64.0.0', 10, 'cgnat', 'N/A - CGNAT', 'Shared Address Space / CGNAT (RFC 6598)'],
  ['127.0.0.0', 8, 'loopback', 'N/A - Loopback', 'Loopback (RFC 1122)'],
  ['169.254.0.0', 16, 'link_local', 'N/A - Link-Local', 'Link-Local (RFC 3927)'],
  ['172.16.0.0', 12, 'private', 'N/A - Private', 'RFC 1918 Private'],
  ['192.0.0.0', 24, 'reserved', 'N/A - Reserved', 'IETF Protocol Assignments'],
  ['192.0.2.0', 24, 'documentation', 'N/A - Documentation', 'TEST-NET-1 (RFC 5737)'],
  ['192.168.0.0', 16, 'private', 'N/A - Private', 'RFC 1918 Private'],
  ['198.18.0.0', 15, 'benchmark', 'N/A - Reserved', 'Benchmarking (RFC 2544)'],
  ['198.51.100.0', 24, 'documentation', 'N/A - Documentation', 'TEST-NET-2 (RFC 5737)'],
  ['203.0.113.0', 24, 'documentation', 'N/A - Documentation', 'TEST-NET-3 (RFC 5737)'],
  ['224.0.0.0', 4, 'multicast', 'N/A - Multicast', 'Multicast (RFC 5771)'],
  ['240.0.0.0', 4, 'reserved', 'N/A - Reserved', 'Reserved for future use (RFC 1112)']
];

const IPV4_NOTABLE_PUBLIC_RANGES = [
  ['21.0.0.0', 8, 'DDN-RVN (21.0.0.0/8) - Dải lịch sử US DoD; thường cần đối chiếu X-Forwarded-For/WAF/proxy hoặc kiểm tra nguồn cấp IP.']
];

export function classifyIp(rawIp) {
  const ip = String(rawIp || '').trim();
  const version = isIP(ip);
  if (!version) {
    return { ip, valid: false, version: 0, scope: 'invalid', isPublic: false, tiLabel: 'Invalid IP', notes: [] };
  }
  if (version === 4) {
    const n = ipv4ToInt(ip);
    for (const [base, prefix, scope, tiLabel, note] of IPV4_SPECIAL_RANGES) {
      if (inCidr4(n, base, prefix)) {
        return { ip, valid: true, version: 4, scope, isPublic: false, tiLabel, cidr: `${base}/${prefix}`, notes: [note] };
      }
    }
    const notes = [];
    for (const [base, prefix, note] of IPV4_NOTABLE_PUBLIC_RANGES) {
      if (inCidr4(n, base, prefix)) notes.push(note);
    }
    return { ip, valid: true, version: 4, scope: 'public', isPublic: true, tiLabel: null, notes };
  }
  const lower = ip.toLowerCase();
  if (lower === '::1' || lower === '0:0:0:0:0:0:0:1') {
    return { ip, valid: true, version: 6, scope: 'loopback', isPublic: false, tiLabel: 'N/A - Loopback', notes: ['IPv6 Loopback'] };
  }
  if (lower === '::' || lower === '0:0:0:0:0:0:0:0') {
    return { ip, valid: true, version: 6, scope: 'reserved', isPublic: false, tiLabel: 'N/A - Reserved', notes: ['IPv6 Unspecified'] };
  }
  if (/^f[cd][0-9a-f]{2}:/.test(lower)) {
    return { ip, valid: true, version: 6, scope: 'private', isPublic: false, tiLabel: 'N/A - Private', notes: ['IPv6 Unique Local Address (fc00::/7)'] };
  }
  if (/^fe[89ab][0-9a-f]:/.test(lower)) {
    return { ip, valid: true, version: 6, scope: 'link_local', isPublic: false, tiLabel: 'N/A - Link-Local', notes: ['IPv6 Link-Local (fe80::/10)'] };
  }
  if (/^ff[0-9a-f]{2}:/.test(lower)) {
    return { ip, valid: true, version: 6, scope: 'multicast', isPublic: false, tiLabel: 'N/A - Multicast', notes: ['IPv6 Multicast (ff00::/8)'] };
  }
  if (lower.startsWith('2001:db8:') || lower.startsWith('2001:0db8:')) {
    return { ip, valid: true, version: 6, scope: 'documentation', isPublic: false, tiLabel: 'N/A - Documentation', notes: ['IPv6 Documentation (2001:db8::/32)'] };
  }
  return { ip, valid: true, version: 6, scope: 'public', isPublic: true, tiLabel: null, notes: [] };
}

export function extractIpsFromText(text) {
  const s = String(text || '');
  const found = [];
  const seen = new Set();
  const v4Re = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])/g;
  for (const m of s.matchAll(v4Re)) {
    const ip = m[0];
    if (isIP(ip) === 4 && !seen.has(ip)) {
      seen.add(ip);
      found.push(ip);
    }
  }
  const v6Re = /(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])/g;
  for (const m of s.matchAll(v6Re)) {
    const ip = m[0];
    if (ip.includes(':') && isIP(ip) === 6 && !seen.has(ip.toLowerCase())) {
      seen.add(ip.toLowerCase());
      found.push(ip);
    }
  }
  return found;
}

export function normalizeIpInputs({ ip, ips, text, excludeIps = [] } = {}) {
  const rawList = [];
  if (ip) rawList.push(ip);
  if (Array.isArray(ips)) rawList.push(...ips);
  if (text) rawList.push(...extractIpsFromText(text));

  const excludeSet = new Set((Array.isArray(excludeIps) ? excludeIps : []).map(x => String(x).trim().toLowerCase()).filter(Boolean));
  const seen = new Set();
  const validIps = [];
  const invalid = [];
  const excluded = [];

  for (const raw of rawList) {
    const candidate = String(raw ?? '').trim();
    if (!candidate) continue;
    const key = candidate.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    if (excludeSet.has(key)) {
      excluded.push(candidate);
      continue;
    }
    if (isIP(candidate)) validIps.push(candidate);
    else invalid.push(candidate);
  }
  return { validIps, invalid, excluded };
}

export function validateCidr(cidr) {
  const s = String(cidr || '').trim();
  const parts = s.split('/');
  if (parts.length !== 2) return { valid: false, cidr: s, reason: 'CIDR_FORMAT_INVALID' };
  const [addr, maskStr] = parts;
  const version = isIP(addr);
  if (!version) return { valid: false, cidr: s, reason: 'CIDR_IP_INVALID' };
  if (!/^\d+$/.test(maskStr)) return { valid: false, cidr: s, reason: 'CIDR_PREFIX_INVALID' };
  const prefix = Number(maskStr);
  const maxPrefix = version === 4 ? 32 : 128;
  if (prefix < 0 || prefix > maxPrefix) return { valid: false, cidr: s, reason: 'CIDR_PREFIX_OUT_OF_RANGE' };
  return { valid: true, cidr: `${addr}/${prefix}`, address: addr, prefix, version, classification: classifyIp(addr) };
}

export function createTiCache(cachePath = DEFAULT_CACHE_PATH) {
  if (cachePath !== ':memory:') {
    mkdirSync(dirname(cachePath), { recursive: true });
  }
  const db = new DatabaseSync(cachePath);
  db.exec(`
    CREATE TABLE IF NOT EXISTS ti_cache (
      provider TEXT NOT NULL,
      target TEXT NOT NULL,
      fetched_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      payload_json TEXT NOT NULL,
      PRIMARY KEY (provider, target)
    );
    CREATE INDEX IF NOT EXISTS idx_ti_cache_expires ON ti_cache (expires_at);
  `);
  const getStmt = db.prepare('SELECT fetched_at, expires_at, payload_json FROM ti_cache WHERE provider = ? AND target = ?');
  const setStmt = db.prepare(`
    INSERT INTO ti_cache (provider, target, fetched_at, expires_at, payload_json)
    VALUES (?, ?, ?, ?, ?)
    ON CONFLICT(provider, target) DO UPDATE SET
      fetched_at = excluded.fetched_at,
      expires_at = excluded.expires_at,
      payload_json = excluded.payload_json
  `);
  const countStmt = db.prepare('SELECT COUNT(*) AS total, provider FROM ti_cache GROUP BY provider');
  const clearStmt = db.prepare('DELETE FROM ti_cache');
  const clearExpiredStmt = db.prepare('DELETE FROM ti_cache WHERE expires_at < ?');

  const limiter = attachLimiterAndFeeds(db);

  return {
    path: cachePath,
    get(provider, target, now = Date.now()) {
      const row = getStmt.get(provider, target);
      if (!row || row.expires_at < now) return null;
      try {
        return { fetchedAt: new Date(row.fetched_at).toISOString(), data: JSON.parse(row.payload_json) };
      } catch {
        return null;
      }
    },
    getStale(provider, target, now = Date.now()) {
      const row = getStmt.get(provider, target);
      if (!row) return null;
      try {
        const ageHours = Math.round(((now - row.fetched_at) / 3600000) * 10) / 10;
        return {
          fetchedAt: new Date(row.fetched_at).toISOString(),
          expired: row.expires_at < now,
          ageHours,
          data: JSON.parse(row.payload_json)
        };
      } catch {
        return null;
      }
    },
    set(provider, target, data, ttlMs = DEFAULT_TTL_MS, now = Date.now()) {
      setStmt.run(provider, target, now, now + ttlMs, JSON.stringify(data));
    },
    stats(now = Date.now()) {
      clearExpiredStmt.run(now);
      const rows = countStmt.all();
      const byProvider = {};
      let total = 0;
      for (const r of rows) {
        byProvider[r.provider] = Number(r.total);
        total += Number(r.total);
      }
      return { path: cachePath, totalEntries: total, byProvider };
    },
    clear() {
      const info = clearStmt.run();
      return { deleted: Number(info.changes ?? 0) };
    },
    ...limiter,
    close() {
      db.close();
    }
  };
}

let sharedCache = null;
export function closeSharedCache() {
  if (sharedCache) {
    try { sharedCache.close(); } catch { /* ignore */ }
    sharedCache = null;
  }
}

function getSharedCache(cachePath = DEFAULT_CACHE_PATH) {
  if (!sharedCache || sharedCache.path !== cachePath) {
    if (sharedCache) {
      try { sharedCache.close(); } catch { /* ignore */ }
    }
    sharedCache = createTiCache(cachePath);
  }
  return sharedCache;
}

function redactSecretFromText(text, secret) {
  let out = String(text || '');
  if (secret && secret.length >= 6) {
    out = out.split(secret).join('[REDACTED]');
  }
  return out.slice(0, 300);
}

function mapAbuseCategories(ids) {
  const out = [];
  const seen = new Set();
  for (const id of ids || []) {
    const num = Number(id);
    const label = ABUSEIPDB_CATEGORIES[num] || `Category ${num}`;
    if (!seen.has(label)) {
      seen.add(label);
      out.push(label);
    }
  }
  return out;
}

async function queryAbuseIpDb(ip, { apiKey, maxAgeInDays = 90, verbose = false, timeoutMs, fetchImpl }) {
  if (!apiKey) {
    return { ok: false, skipped: true, errorCode: 'ABUSEIPDB_API_KEY_MISSING', message: 'Chưa cấu hình ABUSEIPDB_API_KEY. Chạy scripts/ti-setup.ps1 để nhập API key.' };
  }
  const params = new URLSearchParams({ ipAddress: ip, maxAgeInDays: String(Math.max(1, Math.min(365, maxAgeInDays))) });
  if (verbose) params.set('verbose', 'true');
  const url = `https://api.abuseipdb.com/api/v2/check?${params.toString()}`;
  const res = await safeFetch(url, { headers: { Key: apiKey }, timeoutMs, fetchImpl, secret: apiKey });
  if (res.status === 401 || res.status === 403) {
    return { ok: false, fatal: 'AUTH_ERROR', status: res.status, headers: res.headers, errorCode: 'ABUSEIPDB_AUTH_FAILED', message: 'API key AbuseIPDB không hợp lệ hoặc bị từ chối.' };
  }
  if (res.status === 429) {
    return { ok: false, fatal: 'RATE_LIMITED', status: 429, headers: res.headers, errorCode: 'ABUSEIPDB_RATE_LIMITED', message: 'Hết quota hoặc bị giới hạn tốc độ AbuseIPDB (HTTP 429).', rateLimit: res.rateLimit };
  }
  if (!res.ok || !res.json?.data) {
    const detail = res.json?.errors?.[0]?.detail || res.message || res.text;
    return { ok: false, status: res.status, errorCode: res.errorCode || 'ABUSEIPDB_REQUEST_FAILED', message: redactSecretFromText(detail, apiKey) };
  }
  const d = res.json.data;
  const rawReports = Array.isArray(d.reports) ? d.reports : [];
  const categoryIds = rawReports.flatMap(r => Array.isArray(r.categories) ? r.categories : []);
  const categories = mapAbuseCategories(categoryIds);
  const recentReports = verbose
    ? rawReports.slice(0, 5).map(r => ({
        reportedAt: r.reportedAt,
        categories: mapAbuseCategories(r.categories),
        comment: typeof r.comment === 'string' ? r.comment.slice(0, 200) : '',
        reporterCountryCode: r.reporterCountryCode || null
      }))
    : undefined;
  return {
    ok: true,
    provider: 'abuseipdb',
    abuseConfidenceScore: Number(d.abuseConfidenceScore ?? 0),
    totalReports: Number(d.totalReports ?? 0),
    numDistinctUsers: Number(d.numDistinctUsers ?? 0),
    lastReportedAt: d.lastReportedAt || null,
    countryCode: d.countryCode || null,
    isp: d.isp || null,
    domain: d.domain || null,
    usageType: d.usageType || null,
    hostnames: Array.isArray(d.hostnames) ? d.hostnames.slice(0, 5) : [],
    isWhitelisted: Boolean(d.isWhitelisted),
    isTor: Boolean(d.isTor),
    categories,
    recentReports,
    rateLimit: res.rateLimit,
    sourceUrl: `https://www.abuseipdb.com/check/${encodeURIComponent(ip)}`
  };
}

async function queryGreyNoise(ip, { apiKey, timeoutMs, fetchImpl }) {
  const headers = apiKey ? { key: apiKey } : {};
  const url = `https://api.greynoise.io/v3/community/${encodeURIComponent(ip)}`;
  const res = await safeFetch(url, { headers, timeoutMs, fetchImpl, secret: apiKey });
  if (res.status === 404 && res.json) {
    return {
      ok: true,
      provider: 'greynoise',
      noise: Boolean(res.json.noise),
      riot: Boolean(res.json.riot),
      classification: 'unknown',
      name: null,
      lastSeen: null,
      statusLabel: 'Not observed',
      message: res.json.message || 'IP not observed scanning the internet.',
      sourceUrl: `https://viz.greynoise.io/ip/${encodeURIComponent(ip)}`
    };
  }
  if (res.status === 429) {
    return { ok: false, fatal: 'RATE_LIMITED', status: 429, headers: res.headers, errorCode: 'GREYNOISE_RATE_LIMITED', message: 'Giới hạn tốc độ GreyNoise Community API (HTTP 429, 50/tuần).' };
  }
  if (res.status === 401 || res.status === 403) {
    return { ok: false, fatal: 'AUTH_ERROR', status: res.status, headers: res.headers, errorCode: 'GREYNOISE_AUTH_FAILED', message: 'API key GreyNoise không hợp lệ hoặc bị từ chối.' };
  }
  if (!res.ok || !res.json) {
    return { ok: false, status: res.status, errorCode: res.errorCode || 'GREYNOISE_REQUEST_FAILED', message: res.message || res.text };
  }
  const d = res.json;
  const noise = Boolean(d.noise);
  const riot = Boolean(d.riot);
  const classification = String(d.classification || 'unknown').toLowerCase();
  let statusLabel = 'Not observed';
  if (riot) statusLabel = 'RIOT (Benign Service)';
  else if (noise && classification === 'malicious') statusLabel = 'Observed Malicious';
  else if (noise && classification === 'benign') statusLabel = 'Observed Benign';
  else if (noise) statusLabel = 'Observed Noise';
  return {
    ok: true,
    provider: 'greynoise',
    noise,
    riot,
    classification,
    name: d.name || null,
    lastSeen: d.last_seen || null,
    statusLabel,
    message: d.message || null,
    sourceUrl: d.link || `https://viz.greynoise.io/ip/${encodeURIComponent(ip)}`
  };
}

async function queryOtx(ip, { apiKey, timeoutMs, fetchImpl }) {
  const family = isIP(ip) === 6 ? 'IPv6' : 'IPv4';
  const headers = apiKey ? { 'X-OTX-API-KEY': apiKey } : {};
  const url = `https://otx.alienvault.com/api/v1/indicators/${family}/${encodeURIComponent(ip)}/general`;
  const res = await safeFetch(url, { headers, timeoutMs, fetchImpl, secret: apiKey });
  if (res.status === 401 || res.status === 403) {
    return { ok: false, fatal: 'AUTH_ERROR', status: res.status, headers: res.headers, errorCode: 'OTX_AUTH_FAILED', message: 'API key AlienVault OTX không hợp lệ hoặc bị từ chối.' };
  }
  if (res.status === 429) {
    return { ok: false, fatal: 'RATE_LIMITED', status: 429, headers: res.headers, errorCode: 'OTX_RATE_LIMITED', message: 'Giới hạn tốc độ AlienVault OTX (HTTP 429).' };
  }
  if (!res.ok || !res.json) {
    return { ok: false, status: res.status, errorCode: res.errorCode || 'OTX_REQUEST_FAILED', message: res.message || res.text };
  }
  const d = res.json;
  const pulsesRaw = Array.isArray(d.pulse_info?.pulses) ? d.pulse_info.pulses : [];
  const pulseCount = Number(d.pulse_info?.count ?? pulsesRaw.length ?? 0);
  return {
    ok: true,
    provider: 'otx',
    pulseCount,
    reputation: Number(d.reputation ?? 0),
    countryName: d.country_name || null,
    countryCode: d.country_code || null,
    asn: d.asn || null,
    pulses: pulsesRaw.slice(0, 5).map(p => ({
      id: p.id,
      name: p.name,
      created: p.created,
      tags: Array.isArray(p.tags) ? p.tags.slice(0, 6) : [],
      url: p.id ? `https://otx.alienvault.com/pulse/${encodeURIComponent(p.id)}` : null
    })),
    sourceUrl: `https://otx.alienvault.com/indicator/ip/${encodeURIComponent(ip)}`
  };
}

async function queryVirusTotal(ip, { apiKey, timeoutMs, fetchImpl }) {
  if (!apiKey) {
    return { ok: false, skipped: true, errorCode: 'VIRUSTOTAL_API_KEY_MISSING', message: 'Chưa cấu hình VIRUSTOTAL_API_KEY. Chạy scripts/ti-setup.ps1 để nhập API key.' };
  }
  const url = `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(ip)}`;
  const res = await safeFetch(url, { headers: { 'x-apikey': apiKey }, timeoutMs, fetchImpl, secret: apiKey });
  if (res.status === 401 || res.status === 403) {
    return { ok: false, fatal: 'AUTH_ERROR', status: res.status, headers: res.headers, errorCode: 'VIRUSTOTAL_AUTH_FAILED', message: 'API key VirusTotal không hợp lệ hoặc bị từ chối.' };
  }
  if (res.status === 429) {
    return { ok: false, fatal: 'RATE_LIMITED', status: 429, headers: res.headers, errorCode: 'VIRUSTOTAL_RATE_LIMITED', message: 'Hết quota VirusTotal (HTTP 429 — 4 req/phút hoặc 500 req/ngày).' };
  }
  if (!res.ok || !res.json?.data?.attributes) {
    return { ok: false, status: res.status, errorCode: res.errorCode || 'VIRUSTOTAL_REQUEST_FAILED', message: res.message || res.text };
  }
  const a = res.json.data.attributes;
  const stats = a.last_analysis_stats || {};
  return {
    ok: true,
    provider: 'virustotal',
    malicious: Number(stats.malicious ?? 0),
    suspicious: Number(stats.suspicious ?? 0),
    harmless: Number(stats.harmless ?? 0),
    undetected: Number(stats.undetected ?? 0),
    reputation: Number(a.reputation ?? 0),
    asOwner: a.as_owner || null,
    asn: a.asn || null,
    country: a.country || null,
    network: a.network || null,
    sourceUrl: `https://www.virustotal.com/gui/ip-address/${encodeURIComponent(ip)}`
  };
}

async function queryIpInfo(ip, { apiKey, timeoutMs, fetchImpl }) {
  // Prefer IPinfo Lite (unlimited requests!) when a free token is configured.
  const useLite = Boolean(apiKey);
  const url = useLite
    ? `https://api.ipinfo.io/lite/${encodeURIComponent(ip)}?token=${encodeURIComponent(apiKey)}`
    : `https://ipinfo.io/${encodeURIComponent(ip)}/json`;
  const res = await safeFetch(url, { timeoutMs, fetchImpl, secret: apiKey });
  if (res.status === 429) {
    return { ok: false, fatal: 'RATE_LIMITED', status: 429, headers: res.headers, errorCode: 'IPINFO_RATE_LIMITED', message: 'Giới hạn tốc độ IPInfo (HTTP 429).' };
  }
  if (res.status === 401 || res.status === 403) {
    return { ok: false, fatal: 'AUTH_ERROR', status: res.status, headers: res.headers, errorCode: 'IPINFO_AUTH_FAILED', message: 'Token IPInfo không hợp lệ hoặc bị từ chối.' };
  }
  if (!res.ok || !res.json) {
    return { ok: false, status: res.status, errorCode: res.errorCode || 'IPINFO_REQUEST_FAILED', message: res.message || res.text };
  }
  const d = res.json;
  const org = d.org || (d.asn ? `${d.asn} ${d.as_name || ''}`.trim() : null);
  return {
    ok: true,
    provider: 'ipinfo',
    tier: useLite ? 'lite' : 'public',
    hostname: d.hostname || null,
    city: d.city || null,
    region: d.region || null,
    country: d.country || d.country_code || null,
    org,
    asn: d.asn || null,
    asDomain: d.as_domain || null,
    loc: d.loc || null,
    timezone: d.timezone || null,
    bogon: Boolean(d.bogon),
    sourceUrl: `https://ipinfo.io/${encodeURIComponent(ip)}`
  };
}

async function queryCleanTalk(ip, { apiKey, timeoutMs, fetchImpl }) {
  if (!apiKey) {
    return { ok: false, skipped: true, errorCode: 'CLEANTALK_API_KEY_MISSING', message: 'Chưa cấu hình CLEANTALK_API_KEY.' };
  }
  const params = new URLSearchParams({ method_name: 'spam_check', ip, auth_key: apiKey });
  const url = `https://api.cleantalk.org/?${params.toString()}`;
  const res = await safeFetch(url, { timeoutMs, fetchImpl, secret: apiKey });
  if (res.status === 401 || res.status === 403) {
    return { ok: false, fatal: 'AUTH_ERROR', status: res.status, headers: res.headers, errorCode: 'CLEANTALK_AUTH_FAILED', message: 'API key CleanTalk không hợp lệ.' };
  }
  if (res.status === 429) {
    return { ok: false, fatal: 'RATE_LIMITED', status: 429, headers: res.headers, errorCode: 'CLEANTALK_RATE_LIMITED', message: 'Giới hạn tốc độ CleanTalk (HTTP 429).' };
  }
  const entry = res.json?.data?.[ip];
  if (!res.ok || !entry) {
    return { ok: false, status: res.status, errorCode: res.errorCode || 'CLEANTALK_REQUEST_FAILED', message: res.message || res.text };
  }
  return {
    ok: true,
    provider: 'cleantalk',
    appears: Boolean(entry.appears),
    spamRate: Number(entry.spam_rate ?? 0),
    frequency: Number(entry.frequency ?? 0),
    updated: entry.updated || null,
    country: entry.country || null,
    inAntispam: Boolean(entry.in_antispam),
    sourceUrl: `https://cleantalk.org/blacklists/${encodeURIComponent(ip)}`
  };
}

const PROVIDER_HANDLERS = {
  abuseipdb: queryAbuseIpDb,
  internetdb: queryInternetDb,
  greynoise: queryGreyNoise,
  otx: queryOtx,
  virustotal: queryVirusTotal,
  ipinfo: queryIpInfo,
  cleantalk: queryCleanTalk,
  stopforumspam: (ip, opts) => queryStopForumSpam(ip, { kind: 'ip', ...opts }),
  ripestat: queryRipeStat,
  ipwhois: queryIpWhois,
  ipapi_com: queryIpApiCom,
  proxycheck: queryProxyCheck,
  threatfox: queryThreatFox
};

export function selectDefaultProviders(options = {}) {
  const includeTight = Boolean(options.includeTightProviders);
  const active = [];
  for (const id of ALL_PROVIDER_IDS) {
    const spec = PROVIDER_SPECS[id];
    const key = resolveProviderKey(id, options);
    if (spec.onDemand && !includeTight) continue;
    if (!spec.defaultEnabled && !includeTight) continue;
    if (!spec.keyRequired || key.value) {
      active.push(id);
    }
  }
  return active;
}

// Strip raw Response headers before storing in SQLite cache or returning MCP JSON.
function sanitizeResult(out) {
  if (!out || typeof out !== 'object') return out;
  const { headers: _h, ...rest } = out;
  return rest;
}

// Automatic failover chains when a primary provider hits rate-limit, cooldown, or error.
// Tight-quota providers (virustotal) are only used as backup when urgent=true.
export const IP_FALLBACK_CHAINS = Object.freeze({
  abuseipdb: ['stopforumspam', 'proxycheck', 'threatfox', 'cleantalk'],
  ipinfo: ['ipwhois', 'ipapi_com', 'ripestat'],
  ipwhois: ['ipapi_com', 'ripestat', 'ipinfo'],
  ipapi_com: ['ipwhois', 'ripestat', 'ipinfo'],
  otx: ['proxycheck', 'threatfox'],
  internetdb: ['ripestat', 'ipwhois'],
  greynoise: ['internetdb', 'proxycheck'],
  virustotal: ['otx', 'abuseipdb', 'stopforumspam', 'proxycheck'],
  threatfox: ['stopforumspam', 'proxycheck', 'otx'],
  proxycheck: ['stopforumspam', 'ipapi_com']
});

export const INDICATOR_FALLBACK_CHAINS = Object.freeze({
  domain: {
    otx: ['threatfox', 'urlscan'],
    urlscan: ['otx', 'urlhaus'],
    virustotal: ['otx', 'urlscan', 'threatfox', 'urlhaus'],
    threatfox: ['otx', 'urlhaus'],
    urlhaus: ['otx', 'urlscan'],
    rdap: ['doh']
  },
  url: {
    otx: ['urlhaus', 'threatfox', 'urlscan'],
    urlscan: ['otx', 'urlhaus'],
    urlhaus: ['otx', 'urlscan'],
    virustotal: ['otx', 'urlhaus', 'threatfox', 'urlscan']
  },
  hash: {
    malwarebazaar: ['threatfox', 'cymru_mhr', 'otx', 'hashlookup'],
    threatfox: ['malwarebazaar', 'cymru_mhr', 'otx'],
    otx: ['malwarebazaar', 'threatfox', 'cymru_mhr', 'hashlookup'],
    cymru_mhr: ['hashlookup', 'otx'],
    virustotal: ['malwarebazaar', 'threatfox', 'cymru_mhr', 'hashlookup', 'otx']
  },
  cve: {
    nvd: ['epss'],
    epss: ['nvd']
  },
  email: {
    xposedornot: ['stopforumspam'],
    stopforumspam: ['xposedornot']
  }
});

function isRecoverableFailure(result) {
  if (!result || result.ok) return false;
  if (result.rateLimited) return true;
  if (result.skipped && result.errorCode && (
    result.errorCode.includes('COOLDOWN') ||
    result.errorCode.includes('QUOTA') ||
    result.errorCode.includes('RATE_') ||
    result.errorCode.includes('AUTH_FAILED')
  )) return true;
  if (!result.skipped) return true;
  return false;
}

// Unified helper: cache -> limiter.acquireSlot -> fetch -> limiter.recordOutcome -> cache.set
// If live request is blocked/fails and allowStaleFallback=true, returns expired cache entry transparently.
async function runGuardedProvider({
  cache,
  limiterKey,
  cacheProvider,
  cacheKey,
  ttlMs,
  refresh = false,
  waitForSlot = false,
  allowStaleFallback = true,
  policyOverride = {},
  fn
}) {
  if (!refresh && cache) {
    const cached = cache.get(cacheProvider, cacheKey);
    if (cached) {
      return { hitCache: true, staleFallback: false, value: { ...cached.data, cached: true, fetchedAt: cached.fetchedAt } };
    }
  }
  const tryStale = (reason, liveValue) => {
    if (!allowStaleFallback || !cache?.getStale) return null;
    const stale = cache.getStale(cacheProvider, cacheKey);
    if (!stale) return null;
    return {
      hitCache: true,
      staleFallback: true,
      throttled: Boolean(liveValue?.rateLimited),
      value: {
        ...stale.data,
        cached: true,
        staleFallback: true,
        staleAgeHours: stale.ageHours,
        fetchedAt: stale.fetchedAt,
        fallbackReason: reason,
        liveErrorCode: liveValue?.errorCode || reason,
        liveMessage: liveValue?.message || ''
      }
    };
  };
  if (cache?.acquireSlot) {
    const slot = await cache.acquireSlot(limiterKey, { waitForSlot, policyOverride });
    if (!slot.allowed) {
      const blockedVal = {
        ok: false,
        skipped: true,
        rateLimited: true,
        errorCode: slot.errorCode,
        retryAfterSec: slot.retryAfterSec,
        message: slot.message
      };
      const staleRes = tryStale(slot.errorCode, blockedVal);
      if (staleRes) return staleRes;
      return { hitCache: false, staleFallback: false, throttled: true, value: blockedVal };
    }
  }
  const raw = await fn();
  if (cache?.recordOutcome) {
    cache.recordOutcome(limiterKey, {
      status: raw.status || 0,
      errorCode: raw.errorCode || null,
      message: raw.message || '',
      headers: raw.headers || null,
      fatal: raw.fatal || null
    });
  }
  const clean = sanitizeResult(raw);
  if (clean.ok && cache) {
    cache.set(cacheProvider, cacheKey, clean, ttlMs);
    return { hitCache: false, staleFallback: false, throttled: false, value: { ...clean, cached: false } };
  }
  if (!clean.ok && !clean.skipped) {
    const staleRes = tryStale(clean.errorCode || 'LIVE_ERROR', clean);
    if (staleRes) return staleRes;
  }
  return { hitCache: false, staleFallback: false, throttled: false, value: { ...clean, cached: false } };
}

export function evaluateVerdict(classification, providerResults = {}) {
  if (!classification.isPublic) {
    return {
      tiStatus: classification.tiLabel || 'N/A',
      riskLevel: 'na',
      signals: [...(classification.notes || [])],
      noteVi: classification.notes?.[0] || 'Địa chỉ không công cộng, không đối chiếu TI.'
    };
  }

  const signals = [...(classification.notes || [])];
  let checkedThreatSources = 0;

  const abuse = providerResults.abuseipdb;
  const gn = providerResults.greynoise;
  const otx = providerResults.otx;
  const vt = providerResults.virustotal;
  const ct = providerResults.cleantalk;
  const sfs = providerResults.stopforumspam;
  const tf = providerResults.threatfox;
  const pc = providerResults.proxycheck;
  const ipapi = providerResults.ipapi_com;
  const feodo = providerResults.feodo_tracker;
  const blde = providerResults.blocklist_de;
  const tor = providerResults.tor_exits;
  const idb = providerResults.internetdb;

  let isHigh = false;
  let isSuspicious = false;
  let isHistorical = false;
  let isBenignRiot = false;

  if (feodo?.found) {
    checkedThreatSources++;
    isHigh = true;
    signals.push(`Feodo Tracker (local feed): Botnet C2 ${feodo.malware || ''}`.trim());
  }

  if (blde?.found) {
    checkedThreatSources++;
    isSuspicious = true;
    signals.push('Blocklist.de (local feed): IP tấn công SSH/mail/web/FTP trong 48h gần nhất');
  }

  if (tor?.found) {
    checkedThreatSources++;
    isSuspicious = true;
    signals.push('Tor Project (local feed): Tor Exit Node đang hoạt động');
  }

  if (pc?.ok) {
    checkedThreatSources++;
    if (pc.risk >= 67) {
      isHigh = true;
      signals.push(`proxycheck.io: risk=${pc.risk}${pc.isProxy ? ` (${pc.type || 'Proxy/VPN'})` : ''}`);
    } else if (pc.isProxy || pc.risk >= 33) {
      isSuspicious = true;
      signals.push(`proxycheck.io: ${pc.isProxy ? (pc.type || 'Proxy/VPN') : 'risk'} (risk=${pc.risk})`);
    }
  }

  if (ipapi?.ok && ipapi.isProxy) {
    isSuspicious = true;
    signals.push('ip-api.com: Proxy/VPN detected');
  }

  if (tf?.ok) {
    checkedThreatSources++;
    if (tf.found) {
      isHigh = true;
      const top = tf.matches?.[0]?.malware ? ` (${tf.matches[0].malware})` : '';
      signals.push(`ThreatFox: ${tf.matchCount} IOC${top}`);
    }
  }

  if (abuse?.ok) {
    checkedThreatSources++;
    if (abuse.abuseConfidenceScore >= 50) {
      isHigh = true;
      signals.push(`AbuseIPDB: ${abuse.abuseConfidenceScore}% (${abuse.totalReports} báo cáo)`);
    } else if (abuse.isWhitelisted && abuse.abuseConfidenceScore === 0) {
      isBenignRiot = true;
      signals.push(`AbuseIPDB: Whitelisted, ${abuse.abuseConfidenceScore}% (${abuse.totalReports} báo cáo lịch sử)`);
    } else if (abuse.abuseConfidenceScore >= 10) {
      isSuspicious = true;
      signals.push(`AbuseIPDB: ${abuse.abuseConfidenceScore}% (${abuse.totalReports} báo cáo)`);
    } else if (abuse.abuseConfidenceScore > 0 || abuse.totalReports > 0) {
      isHistorical = true;
      signals.push(`AbuseIPDB: ${abuse.abuseConfidenceScore}% (${abuse.totalReports} báo cáo, mức thấp)`);
    }
    if (abuse.isTor) {
      isSuspicious = true;
      signals.push('Tor Exit Node (AbuseIPDB)');
    }
    if (abuse.categories?.length) {
      signals.push(`Nhóm hành vi AbuseIPDB: ${abuse.categories.join(', ')}`);
    }
  }

  if (vt?.ok) {
    checkedThreatSources++;
    if (vt.malicious >= 3) {
      isHigh = true;
      signals.push(`VirusTotal: ${vt.malicious} malicious, ${vt.suspicious} suspicious`);
    } else if (vt.malicious > 0 || vt.suspicious > 0) {
      isSuspicious = true;
      signals.push(`VirusTotal: ${vt.malicious} malicious, ${vt.suspicious} suspicious`);
    }
  }

  if (gn?.ok) {
    checkedThreatSources++;
    if (gn.riot) {
      isBenignRiot = true;
      signals.push(`GreyNoise RIOT: ${gn.name || 'Dịch vụ hợp lệ đã biết'}`);
    } else if (gn.noise && gn.classification === 'malicious') {
      isHigh = true;
      signals.push(`GreyNoise: Dò quét độc hại (${gn.name || 'malicious'})`);
    } else if (gn.noise) {
      isSuspicious = true;
      signals.push(`GreyNoise: Hoạt động dò quét Internet (${gn.classification})`);
    }
  }

  if (otx?.ok) {
    checkedThreatSources++;
    if (otx.pulseCount > 0) {
      isHistorical = true;
      const topPulse = otx.pulses?.[0]?.name ? ` (“${otx.pulses[0].name}”)` : '';
      signals.push(`AlienVault OTX: ${otx.pulseCount} pulse${topPulse}`);
    }
  }

  if (ct?.ok) {
    checkedThreatSources++;
    if (ct.inAntispam) {
      isSuspicious = true;
      signals.push(`CleanTalk: Đang trong danh sách Anti-Spam (freq=${ct.frequency})`);
    } else if (ct.appears) {
      isHistorical = true;
      signals.push(`CleanTalk: Có lịch sử Spam/Abuse (freq=${ct.frequency})`);
    }
  }

  if (sfs?.ok) {
    checkedThreatSources++;
    if (sfs.appears && sfs.confidence >= 50) {
      isSuspicious = true;
      signals.push(`StopForumSpam: confidence=${sfs.confidence}% (freq=${sfs.frequency})`);
    } else if (sfs.appears) {
      isHistorical = true;
      signals.push(`StopForumSpam: có lịch sử spam (freq=${sfs.frequency})`);
    }
  }

  if (idb?.ok && idb.totalVulns > 0) {
    signals.push(`InternetDB: mở ${idb.ports?.length || 0} port, ${idb.totalVulns} CVE được lập chỉ mục`);
  }

  if (isHigh) {
    return { tiStatus: 'Malicious / High Abuse', riskLevel: 'high', signals, noteVi: 'Có chỉ báo TI rủi ro cao; ưu tiên đối chiếu log và giám sát/chặn nếu có hành vi bất thường.' };
  }
  if (isSuspicious) {
    return { tiStatus: 'Suspicious / Abuse Reported', riskLevel: 'medium', signals, noteVi: 'Có báo cáo lạm dụng hoặc hoạt động dò quét; tiếp tục giám sát kết hợp log hệ thống.' };
  }
  if (isHistorical) {
    return { tiStatus: 'Historical IOC', riskLevel: 'low_medium', signals, noteVi: 'Chỉ báo lịch sử/spam; chưa đủ xác nhận hoạt động độc hại hiện tại.' };
  }
  if (isBenignRiot && checkedThreatSources >= 1) {
    return { tiStatus: 'Benign / Whitelisted', riskLevel: 'info', signals, noteVi: 'IP thuộc danh sách tin cậy/dịch vụ hợp lệ (GreyNoise RIOT hoặc AbuseIPDB Whitelisted); vẫn cần đối chiếu log hành vi thực tế.' };
  }
  if (checkedThreatSources >= 1) {
    return { tiStatus: 'No Threat Found', riskLevel: 'low', signals, noteVi: 'Chưa ghi nhận chỉ báo độc hại trên các nguồn đã tra cứu; không đồng nghĩa IP chắc chắn an toàn.' };
  }
  return { tiStatus: 'Unverified', riskLevel: 'unknown', signals, noteVi: 'Chưa đủ dữ liệu TI để xác định uy tín IP.' };
}

function buildManualLinks(ip, classification) {
  if (!classification.isPublic) return {};
  return {
    abuseipdb: `https://www.abuseipdb.com/check/${encodeURIComponent(ip)}`,
    internetdb: `https://www.shodan.io/host/${encodeURIComponent(ip)}`,
    cleantalk: `https://cleantalk.org/blacklists/${encodeURIComponent(ip)}`,
    greynoise: `https://viz.greynoise.io/ip/${encodeURIComponent(ip)}`,
    otx: `https://otx.alienvault.com/indicator/ip/${encodeURIComponent(ip)}`,
    virustotal: `https://www.virustotal.com/gui/ip-address/${encodeURIComponent(ip)}`,
    ipinfo: `https://ipinfo.io/${encodeURIComponent(ip)}`
  };
}

export function getTiStatus({ env = process.env, envPath = DEFAULT_ENV_PATH, cachePath = DEFAULT_CACHE_PATH } = {}) {
  const providers = ALL_PROVIDER_IDS.map(id => {
    const spec = PROVIDER_SPECS[id];
    const resolved = resolveProviderKey(id, { env, envPath });
    return {
      id: spec.id,
      label: spec.label,
      category: spec.category,
      envKey: spec.envKey,
      keyRequired: spec.keyRequired,
      configured: spec.envKey ? Boolean(resolved.value) : true,
      mode: spec.onDemand ? 'on_demand' : (spec.defaultEnabled ? 'auto' : 'optional'),
      enabledByDefault: Boolean(spec.defaultEnabled && !spec.onDemand && (!spec.keyRequired || resolved.value)),
      keySource: resolved.source,
      keyPreview: maskSecret(resolved.value),
      docsUrl: spec.docsUrl
    };
  }).filter(p => !p.keyRequired || p.configured);

  const extraKeys = Object.values(EXTRA_KEY_SPECS).map(spec => {
    const resolved = resolveEnvKey(spec.envKey, { env, envPath });
    return {
      id: spec.id,
      label: spec.label,
      envKey: spec.envKey,
      configured: Boolean(resolved.value),
      keySource: resolved.source,
      keyPreview: maskSecret(resolved.value),
      docsUrl: spec.docsUrl
    };
  }).filter(k => k.configured);

  let cache = null;
  let quotas = null;
  let feeds = [];
  let activeCooldowns = [];
  try {
    const c = getSharedCache(cachePath);
    cache = c.stats();
    quotas = c.getQuotaSnapshot();
    feeds = c.listFeeds();
    activeCooldowns = Object.entries(quotas)
      .filter(([, q]) => q.cooldownActive)
      .map(([provider, q]) => ({ provider, until: q.cooldownUntil, remainingSec: q.cooldownRemainingSec, reason: q.cooldownReason, message: q.cooldownMessage }));
  } catch (err) {
    cache = { path: cachePath, error: err?.message || 'CACHE_ERROR' };
  }

  return {
    envPath,
    providers,
    extraKeys,
    indicatorTypes: INDICATOR_TYPES,
    staticFeeds: STATIC_FEED_IDS,
    cache,
    activeCooldowns,
    quotas,
    feeds,
    setupHint: 'Để nhập hoặc cập nhật API key bảo mật (AbuseIPDB, VirusTotal, abuse.ch, IPinfo Lite, urlscan, NVD — không dán vào chat), chạy: powershell -ExecutionPolicy Bypass -File "siem-mcp/scripts/ti-setup.ps1"'
  };
}

export function clearTiCooldown({ provider = null, cachePath = DEFAULT_CACHE_PATH } = {}) {
  const c = getSharedCache(cachePath);
  return c.clearCooldown(provider || null);
}

export function buildReportSummary(results) {
  const counts = {};
  const notable = [];
  const greynoiseCounts = { 'Not observed': 0, 'Observed Malicious': 0, 'Observed Benign': 0, 'Observed Noise': 0, 'RIOT (Benign Service)': 0, 'Not checked': 0, 'N/A': 0 };

  for (const r of results) {
    counts[r.tiStatus] = (counts[r.tiStatus] || 0) + 1;
    if (!r.classification.isPublic) {
      greynoiseCounts['N/A']++;
    } else if (r.providers.greynoise?.ok) {
      const lbl = r.providers.greynoise.statusLabel || 'Not observed';
      greynoiseCounts[lbl] = (greynoiseCounts[lbl] || 0) + 1;
    } else {
      greynoiseCounts['Not checked']++;
    }
    if (['high', 'medium', 'low_medium'].includes(r.riskLevel)) {
      notable.push({
        ip: r.ip,
        tiStatus: r.tiStatus,
        abuseScore: r.providers.abuseipdb?.ok ? r.providers.abuseipdb.abuseConfidenceScore : null,
        abuseReports: r.providers.abuseipdb?.ok ? r.providers.abuseipdb.totalReports : null,
        greynoise: r.providers.greynoise?.ok ? r.providers.greynoise.statusLabel : null,
        otxPulses: r.providers.otx?.ok ? r.providers.otx.pulseCount : null,
        vtMalicious: r.providers.virustotal?.ok ? r.providers.virustotal.malicious : null,
        openPorts: r.providers.internetdb?.ok ? (r.providers.internetdb.ports?.length || 0) : null,
        org: r.providers.ipinfo?.ok ? r.providers.ipinfo.org : (r.providers.abuseipdb?.ok ? r.providers.abuseipdb.isp : null),
        country: r.providers.ipinfo?.ok ? r.providers.ipinfo.country : (r.providers.abuseipdb?.ok ? r.providers.abuseipdb.countryCode : null),
        signals: r.signals
      });
    }
  }

  return {
    checkedAtGmt7: new Date(Date.now() + 7 * 3600 * 1000).toISOString().replace('T', ' ').slice(0, 19) + ' GMT+7',
    totalIps: results.length,
    tiStatusCounts: counts,
    greynoiseCounts,
    notableIps: notable
  };
}

export async function checkIps(input = {}, deps = {}) {
  const {
    ip,
    ips,
    text,
    excludeIps,
    providers: requestedProviders,
    includeTightProviders = false,
    includeLocalFeeds = true,
    allowFallback = true,
    allowStaleFallback = true,
    urgent = false,
    maxAgeInDays = 90,
    verbose = false,
    refresh = false,
    concurrency = DEFAULT_CONCURRENCY,
    maxIps = 100,
    ttlMs,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    includeReportSummary = true,
    includeLinks = true
  } = input;

  const env = deps.env ?? process.env;
  const envPath = deps.envPath ?? DEFAULT_ENV_PATH;
  const fetchImpl = deps.fetchImpl ?? fetch;
  const cache = deps.cache ?? getSharedCache(deps.cachePath ?? DEFAULT_CACHE_PATH);

  const normalized = normalizeIpInputs({ ip, ips, text, excludeIps });
  const cappedLimit = Math.max(1, Math.min(MAX_BATCH_IPS, Number(maxIps) || 100));
  const truncated = normalized.validIps.length > cappedLimit;
  const targetIps = normalized.validIps.slice(0, cappedLimit);

  const selectedProviders = (Array.isArray(requestedProviders) && requestedProviders.length
    ? [...new Set(requestedProviders)]
    : selectDefaultProviders({ env, envPath, includeTightProviders })
  ).filter(id => Object.hasOwn(PROVIDER_SPECS, id));

  if (!selectedProviders.length) {
    throw Error('TI_NO_PROVIDERS_SELECTED');
  }

  const providerBreaker = new Map();
  const keyCache = new Map();
  for (const pid of selectedProviders) {
    keyCache.set(pid, resolveProviderKey(pid, { env, envPath }).value);
  }

  const warnings = [];
  if (selectedProviders.includes('abuseipdb') && !keyCache.get('abuseipdb')) {
    warnings.push('ABUSEIPDB_API_KEY chưa được cấu hình — AbuseIPDB bị bỏ qua. Chạy siem-mcp/scripts/ti-setup.ps1 để nhập API key.');
  }
  if (selectedProviders.includes('virustotal') && !keyCache.get('virustotal')) {
    warnings.push('VIRUSTOTAL_API_KEY chưa được cấu hình — VirusTotal bị bỏ qua. Chạy siem-mcp/scripts/ti-setup.ps1 -KeyName VIRUSTOTAL_API_KEY.');
  }
  if (truncated) {
    warnings.push(`Danh sách IP vượt quá maxIps=${cappedLimit}; chỉ xử lý ${cappedLimit}/${normalized.validIps.length} IP.`);
  }
  if (normalized.invalid.length) {
    warnings.push(`Bỏ qua ${normalized.invalid.length} giá trị không phải IP hợp lệ.`);
  }
  if (!requestedProviders && !includeTightProviders) {
    warnings.push('GreyNoise (45/tuần) & VirusTotal (4/phút, 450/ngày) đang ở chế độ on-demand để tránh vượt giới hạn; truyền providers=["virustotal"] hoặc includeTightProviders=true khi cần soi sâu.');
  }

  const feodoMeta = includeLocalFeeds && cache?.getFeedMeta ? cache.getFeedMeta('feodo_tracker') : null;
  const blocklistMeta = includeLocalFeeds && cache?.getFeedMeta ? cache.getFeedMeta('blocklist_de') : null;
  const torMeta = includeLocalFeeds && cache?.getFeedMeta ? cache.getFeedMeta('tor_exits') : null;
  const results = new Array(targetIps.length);
  const workerCount = Math.max(1, Math.min(10, Number(concurrency) || DEFAULT_CONCURRENCY, targetIps.length || 1));
  let cursor = 0;
  let cacheHits = 0;
  let staleFallbacks = 0;
  let fallbackCalls = 0;
  let apiCalls = 0;
  let throttledSkips = 0;

  // Allow VirusTotal polite spacing wait for small targeted lookups (<= 3 IPs), or when urgent=true.
  const allowTightWait = targetIps.length <= 3 || urgent;

  async function runSingleIpProvider(pid, targetIp, providerResults, fallbacksUsed, isFallbackFrom = null) {
    const spec = PROVIDER_SPECS[pid];
    if (!spec) return null;
    const cacheKey = pid === 'abuseipdb'
      ? `${targetIp}|d=${Math.max(1, Math.min(365, maxAgeInDays))}|v=${verbose ? 1 : 0}`
      : targetIp;
    const effectiveTtl = ttlMs ?? spec.ttlMs ?? DEFAULT_TTL_MS;
    const broken = providerBreaker.get(pid);
    if (!refresh && cache) {
      const cached = cache.get(pid, cacheKey);
      if (cached) {
        cacheHits++;
        const val = { ...cached.data, cached: true, fetchedAt: cached.fetchedAt };
        if (isFallbackFrom) val.fallbackFor = isFallbackFrom;
        providerResults[pid] = val;
        return val;
      }
    }
    const apiKey = keyCache.has(pid) ? keyCache.get(pid) : resolveProviderKey(pid, { env, envPath }).value;
    if (!keyCache.has(pid)) keyCache.set(pid, apiKey);
    if (spec.keyRequired && !apiKey) {
      const skip = { ok: false, skipped: true, errorCode: `${pid.toUpperCase()}_API_KEY_MISSING`, message: `Chưa cấu hình ${spec.envKey}.` };
      providerBreaker.set(pid, skip);
      providerResults[pid] = skip;
      return skip;
    }
    if (broken) {
      if (allowStaleFallback && cache?.getStale) {
        const stale = cache.getStale(pid, cacheKey);
        if (stale) {
          staleFallbacks++;
          const val = {
            ...stale.data,
            cached: true,
            staleFallback: true,
            staleAgeHours: stale.ageHours,
            fetchedAt: stale.fetchedAt,
            fallbackReason: broken.errorCode,
            liveErrorCode: broken.errorCode,
            liveMessage: broken.message
          };
          providerResults[pid] = val;
          return val;
        }
      }
      const skip = { ok: false, skipped: true, rateLimited: Boolean(broken.errorCode?.endsWith('_RATE_LIMITED')), errorCode: broken.errorCode, message: broken.message };
      providerResults[pid] = skip;
      return skip;
    }

    const out = await runGuardedProvider({
      cache,
      limiterKey: pid,
      cacheProvider: pid,
      cacheKey,
      ttlMs: effectiveTtl,
      refresh: true, // cache already checked above so breaker logic stays exact
      allowStaleFallback,
      waitForSlot: pid === 'virustotal' ? allowTightWait : (urgent && targetIps.length <= 5),
      fn: async () => {
        apiCalls++;
        if (isFallbackFrom) fallbackCalls++;
        return PROVIDER_HANDLERS[pid](targetIp, { apiKey, maxAgeInDays, verbose, timeoutMs, fetchImpl });
      }
    });

    if (out.staleFallback) {
      staleFallbacks++;
      warnings.push(`${spec.label}: dùng tạm cache cũ (${out.value.staleAgeHours}h trước) do ${out.value.fallbackReason}.`);
    } else if (out.throttled) {
      throttledSkips++;
      warnings.push(`${spec.label}: ${out.value.message}`);
    } else if (out.value.errorCode?.endsWith('_RATE_LIMITED') || out.value.errorCode?.endsWith('_AUTH_FAILED')) {
      providerBreaker.set(pid, { errorCode: out.value.errorCode, message: out.value.message });
      warnings.push(`${spec.label}: ${out.value.message}`);
    }
    const finalVal = isFallbackFrom ? { ...out.value, fallbackFor: isFallbackFrom } : out.value;
    providerResults[pid] = finalVal;
    return finalVal;
  }

  async function processOne(targetIp) {
    const classification = classifyIp(targetIp);
    const providerResults = {};
    const fallbacksUsed = [];
    if (classification.isPublic) {
      if (feodoMeta && cache?.lookupFeedItem) {
        const hit = cache.lookupFeedItem('feodo_tracker', targetIp);
        if (hit) {
          providerResults.feodo_tracker = { ok: true, found: true, ...hit, source: 'local_feed' };
        }
      }
      if (blocklistMeta && cache?.lookupFeedItem) {
        const hit = cache.lookupFeedItem('blocklist_de', targetIp);
        if (hit) {
          providerResults.blocklist_de = { ok: true, found: true, ...hit, source: 'local_feed' };
        }
      }
      if (torMeta && cache?.lookupFeedItem) {
        const hit = cache.lookupFeedItem('tor_exits', targetIp);
        if (hit) {
          providerResults.tor_exits = { ok: true, found: true, ...hit, source: 'local_feed' };
        }
      }

      await Promise.all(selectedProviders.map(pid => runSingleIpProvider(pid, targetIp, providerResults, fallbacksUsed)));

      // Automatic failover swap when a primary provider hit rate-limit/cooldown/error.
      if (allowFallback) {
        for (const failedPid of selectedProviders) {
          const r = providerResults[failedPid];
          if (!isRecoverableFailure(r) || r?.staleFallback) continue;
          const chain = [...(IP_FALLBACK_CHAINS[failedPid] || [])];
          // Only tap VirusTotal as emergency rescue when urgent=true and primary reputation failed.
          if (urgent && failedPid === 'abuseipdb' && !chain.includes('virustotal')) {
            chain.push('virustotal');
          }
          for (const backupPid of chain) {
            if (providerResults[backupPid]) continue;
            const bSpec = PROVIDER_SPECS[backupPid];
            if (!bSpec) continue;
            if (bSpec.onDemand && !urgent) continue;
            const bKey = keyCache.has(backupPid) ? keyCache.get(backupPid) : resolveProviderKey(backupPid, { env, envPath }).value;
            if (!keyCache.has(backupPid)) keyCache.set(backupPid, bKey);
            if (bSpec.keyRequired && !bKey) continue;
            if (providerBreaker.has(backupPid)) continue;
            const backupRes = await runSingleIpProvider(backupPid, targetIp, providerResults, fallbacksUsed, failedPid);
            if (backupRes?.ok) {
              fallbacksUsed.push({ from: failedPid, to: backupPid, reason: r.errorCode || 'FAILED' });
              warnings.push(`Failover: ${failedPid} (${r.errorCode || 'lỗi'}) → tự chuyển sang ${backupPid}.`);
              break;
            }
          }
        }
      }
    }
    const verdict = evaluateVerdict(classification, providerResults);
    const ripeAsn = providerResults.ripestat?.ok && providerResults.ripestat.asns?.[0]
      ? `AS${providerResults.ripestat.asns[0]}${providerResults.ripestat.prefix ? ` (${providerResults.ripestat.prefix})` : ''}`
      : null;
    const entry = {
      ip: targetIp,
      classification,
      ...verdict,
      enrichment: {
        country: providerResults.ipinfo?.country || providerResults.ipwhois?.country || providerResults.ipapi_com?.country || providerResults.abuseipdb?.countryCode || providerResults.proxycheck?.country || providerResults.otx?.countryCode || null,
        org: providerResults.ipinfo?.org || providerResults.ipwhois?.org || providerResults.ipapi_com?.org || providerResults.abuseipdb?.isp || ripeAsn || providerResults.otx?.asn || providerResults.virustotal?.asOwner || null,
        city: providerResults.ipinfo?.city || providerResults.ipwhois?.city || providerResults.ipapi_com?.city || null,
        hostname: providerResults.ipinfo?.hostname || providerResults.ipapi_com?.hostname || providerResults.abuseipdb?.hostnames?.[0] || providerResults.internetdb?.hostnames?.[0] || null,
        usageType: providerResults.abuseipdb?.usageType || (providerResults.ipapi_com?.isHosting ? 'Hosting / Datacenter' : null),
        isProxy: providerResults.proxycheck?.ok ? providerResults.proxycheck.isProxy : (providerResults.ipapi_com?.ok ? providerResults.ipapi_com.isProxy : undefined),
        openPorts: providerResults.internetdb?.ok ? providerResults.internetdb.ports : undefined,
        tags: providerResults.internetdb?.ok ? providerResults.internetdb.tags : undefined
      },
      ...(fallbacksUsed.length ? { fallbacksUsed } : {}),
      providers: providerResults
    };
    if (includeLinks) {
      entry.links = buildManualLinks(targetIp, classification);
    }
    return entry;
  }

  async function worker() {
    while (true) {
      const idx = cursor++;
      if (idx >= targetIps.length) return;
      results[idx] = await processOne(targetIps[idx]);
    }
  }

  await Promise.all(Array.from({ length: workerCount }, () => worker()));

  const response = {
    providersUsed: selectedProviders,
    stats: {
      requested: normalized.validIps.length,
      checked: results.length,
      publicIps: results.filter(r => r.classification.isPublic).length,
      nonPublicIps: results.filter(r => !r.classification.isPublic).length,
      excludedCount: normalized.excluded.length,
      invalidCount: normalized.invalid.length,
      truncated,
      cacheHits,
      staleFallbacks,
      fallbackCalls,
      apiCalls,
      throttledSkips
    },
    warnings: [...new Set(warnings)],
    results
  };
  if (normalized.invalid.length) response.invalidInputs = normalized.invalid.slice(0, 20);
  if (normalized.excluded.length) response.excludedIps = normalized.excluded;
  if (includeReportSummary) response.reportSummary = buildReportSummary(results);
  return response;
}

export async function checkCidr({ cidr, maxAgeInDays = 90, refresh = false, allowStaleFallback = true, timeoutMs = DEFAULT_TIMEOUT_MS } = {}, deps = {}) {
  const parsed = validateCidr(cidr);
  if (!parsed.valid) {
    throw Error(parsed.reason);
  }
  const env = deps.env ?? process.env;
  const envPath = deps.envPath ?? DEFAULT_ENV_PATH;
  const fetchImpl = deps.fetchImpl ?? fetch;
  const cache = deps.cache ?? getSharedCache(deps.cachePath ?? DEFAULT_CACHE_PATH);
  const apiKey = resolveProviderKey('abuseipdb', { env, envPath }).value;

  const base = {
    cidr: parsed.cidr,
    version: parsed.version,
    prefix: parsed.prefix,
    classification: parsed.classification,
    abuseipdb: null
  };

  if (!parsed.classification.isPublic) {
    base.noteVi = `Dải ${parsed.cidr} thuộc nhóm không công cộng (${parsed.classification.tiLabel}); không gọi AbuseIPDB check-block.`;
    return base;
  }
  if (!apiKey) {
    base.abuseipdb = { ok: false, skipped: true, errorCode: 'ABUSEIPDB_API_KEY_MISSING', message: 'Chưa cấu hình ABUSEIPDB_API_KEY. Chạy scripts/ti-setup.ps1 để nhập API key.' };
    return base;
  }

  const days = Math.max(1, Math.min(365, maxAgeInDays));
  const cacheKey = `${parsed.cidr}|d=${days}`;
  const out = await runGuardedProvider({
    cache,
    limiterKey: 'abuseipdb_block',
    cacheProvider: 'abuseipdb_block',
    cacheKey,
    ttlMs: DEFAULT_TTLS.cidr,
    refresh,
    allowStaleFallback,
    fn: async () => {
      const params = new URLSearchParams({ network: parsed.cidr, maxAgeInDays: String(days) });
      const url = `https://api.abuseipdb.com/api/v2/check-block?${params.toString()}`;
      const res = await safeFetch(url, { headers: { Key: apiKey }, timeoutMs, fetchImpl, secret: apiKey });
      if (res.status === 401 || res.status === 403) {
        return { ok: false, fatal: 'AUTH_ERROR', status: res.status, headers: res.headers, errorCode: 'ABUSEIPDB_AUTH_FAILED', message: 'API key AbuseIPDB không hợp lệ hoặc bị từ chối.' };
      }
      if (res.status === 429) {
        return { ok: false, fatal: 'RATE_LIMITED', status: 429, headers: res.headers, errorCode: 'ABUSEIPDB_RATE_LIMITED', message: 'Hết quota hoặc bị giới hạn tốc độ AbuseIPDB (HTTP 429).', rateLimit: res.rateLimit };
      }
      if (!res.ok || !res.json?.data) {
        const detail = res.json?.errors?.[0]?.detail || res.message || res.text;
        return { ok: false, status: res.status, errorCode: res.errorCode || 'ABUSEIPDB_CHECK_BLOCK_FAILED', message: redactSecretFromText(detail, apiKey) };
      }
      const d = res.json.data;
      const reported = Array.isArray(d.reportedAddress) ? d.reportedAddress : [];
      return {
        ok: true,
        networkAddress: d.networkAddress,
        netmask: d.netmask,
        minAddress: d.minAddress,
        maxAddress: d.maxAddress,
        numPossibleHosts: Number(d.numPossibleHosts ?? 0),
        addressSpaceDesc: d.addressSpaceDesc || null,
        reportedCount: reported.length,
        reportedAddresses: reported.slice(0, 50).map(item => ({
          ipAddress: item.ipAddress,
          numReports: Number(item.numReports ?? 0),
          mostRecentReport: item.mostRecentReport || null,
          abuseConfidenceScore: Number(item.abuseConfidenceScore ?? 0),
          countryCode: item.countryCode || null
        })),
        rateLimit: res.rateLimit
      };
    }
  });
  base.abuseipdb = out.value;
  return base;
}

// ---------- Unified Non-IP Indicator Lookup (domain / dns / url / hash / cve / email) ----------

function defaultIndicatorProviders(type, { env, envPath, includeTightProviders = false }) {
  const hasAbuseCh = Boolean(resolveEnvKey('ABUSECH_AUTH_KEY', { env, envPath }).value);
  const hasVt = Boolean(resolveEnvKey('VIRUSTOTAL_API_KEY', { env, envPath }).value);

  const list = [];
  if (type === 'domain') {
    list.push('doh', 'rdap', 'otx', 'urlscan');
    if (hasAbuseCh) list.push('threatfox', 'urlhaus');
    if (includeTightProviders && hasVt) list.push('virustotal');
  } else if (type === 'dns') {
    list.push('doh');
  } else if (type === 'url') {
    list.push('otx', 'urlscan');
    if (hasAbuseCh) list.push('urlhaus', 'threatfox');
    if (includeTightProviders && hasVt) list.push('virustotal');
  } else if (type === 'hash') {
    list.push('hashlookup', 'cymru_mhr', 'otx');
    if (hasAbuseCh) list.push('malwarebazaar', 'threatfox');
    if (includeTightProviders && hasVt) list.push('virustotal');
  } else if (type === 'cve') {
    list.push('epss', 'nvd');
  } else if (type === 'email') {
    list.push('doh', 'xposedornot', 'stopforumspam');
  }
  return list;
}

function summarizeIndicatorVerdict(type, providers) {
  const signals = [];
  let risk = 'low';

  const vt = providers.virustotal;
  const otx = providers.otx;
  const mb = providers.malwarebazaar;
  const tf = providers.threatfox;
  const uh = providers.urlhaus;
  const us = providers.urlscan;
  const hl = providers.hashlookup;
  const mhr = providers.cymru_mhr;
  const rdap = providers.rdap;
  const kev = providers.cisa_kev;
  const epss = providers.epss;
  const nvd = providers.nvd;
  const xon = providers.xposedornot;
  const op = providers.openphish;

  let checked = 0;
  if (op?.found) { checked++; risk = 'high'; signals.push('OpenPhish (local feed): URL phishing đã xác nhận'); }
  if (kev?.found) { checked++; risk = 'high'; signals.push(`CISA KEV: đang bị khai thác thực tế (${kev.dateAdded || 'unknown'})`); }
  if (mb?.ok) { checked++; if (mb.found) { risk = 'high'; signals.push(`MalwareBazaar: ${mb.signature || 'Malware sample'}`); } }
  if (tf?.ok) { checked++; if (tf.found) { risk = 'high'; signals.push(`ThreatFox: ${tf.matchCount} IOC${tf.matches?.[0]?.malware ? ` (${tf.matches[0].malware})` : ''}`); } }
  if (uh?.ok) { checked++; if (uh.found) { risk = 'high'; signals.push(`URLhaus: ${uh.threat || 'malware_url'} (${uh.urlStatus || 'unknown'})`); } }
  if (vt?.ok) {
    checked++;
    if (vt.malicious >= 3) { risk = 'high'; signals.push(`VirusTotal: ${vt.malicious} malicious, ${vt.suspicious} suspicious`); }
    else if (vt.malicious > 0 || vt.suspicious > 0) { if (risk !== 'high') risk = 'medium'; signals.push(`VirusTotal: ${vt.malicious} malicious, ${vt.suspicious} suspicious`); }
  }
  if (us?.ok) {
    checked++;
    const malScans = (us.scans || []).filter(s => s.malicious).length;
    if (malScans > 0) { risk = 'high'; signals.push(`urlscan.io: ${malScans}/${us.scans.length} bản quét gắn cờ malicious`); }
  }
  if (otx?.ok) {
    checked++;
    if (otx.pulseCount > 0) { if (risk === 'low') risk = 'low_medium'; signals.push(`OTX: ${otx.pulseCount} pulse`); }
  }
  if (mhr?.ok) {
    checked++;
    if (mhr.found && mhr.detectionPct >= 30) { risk = 'high'; signals.push(`Team Cymru MHR: ${mhr.detectionPct}% AV phát hiện`); }
    else if (mhr.found && mhr.detectionPct > 0) { if (risk !== 'high') risk = 'medium'; signals.push(`Team Cymru MHR: ${mhr.detectionPct}% AV phát hiện`); }
  }
  if (hl?.ok) {
    checked++;
    if (hl.knownGood) {
      signals.push(`CIRCL Hashlookup: file sạch đã biết (${hl.fileName || hl.productName || 'NSRL'}, trust=${hl.trust})`);
      if (risk === 'low') risk = 'info';
    }
  }
  if (rdap?.ok && rdap.newlyRegistered) {
    if (risk === 'low') risk = 'medium';
    signals.push(`RDAP: domain mới đăng ký (${rdap.ageDays} ngày tuổi)`);
  }
  if (epss?.ok && epss.found) {
    checked++;
    if (epss.epss >= 0.5 && risk !== 'high') risk = 'medium';
    signals.push(`EPSS: ${(epss.epss * 100).toFixed(2)}% (percentile ${(epss.percentile * 100).toFixed(1)}%)`);
  }
  if (nvd?.ok && nvd.found) {
    checked++;
    if (nvd.cvssScore >= 9 && risk === 'low') risk = 'high';
    else if (nvd.cvssScore >= 7 && risk === 'low') risk = 'medium';
    if (nvd.cvssScore !== null) signals.push(`NVD CVSS: ${nvd.cvssScore} (${nvd.cvssSeverity || ''})`);
  }
  if (xon?.ok) {
    checked++;
    if (xon.exposed) { if (risk === 'low') risk = 'medium'; signals.push(`XposedOrNot: lộ lọt trong ${xon.breachCount} breach`); }
  }

  const statusMap = {
    high: 'Malicious / Critical',
    medium: 'Suspicious / Attention',
    low_medium: 'Historical IOC',
    info: 'Known Good / Benign',
    low: checked > 0 ? 'No Threat Found' : 'Unverified'
  };
  return {
    tiStatus: statusMap[risk] || 'Unverified',
    riskLevel: checked > 0 ? risk : 'unknown',
    signals
  };
}

export async function checkIndicators(input = {}, deps = {}) {
  const {
    value,
    values,
    type: explicitType,
    providers: requestedProviders,
    recordTypes,
    includeSubdomains = false,
    includeTightProviders = false,
    allowFallback = true,
    allowStaleFallback = true,
    urgent = false,
    refresh = false,
    timeoutMs = DEFAULT_TIMEOUT_MS
  } = input;

  const env = deps.env ?? process.env;
  const envPath = deps.envPath ?? DEFAULT_ENV_PATH;
  const fetchImpl = deps.fetchImpl ?? fetch;
  const cache = deps.cache ?? getSharedCache(deps.cachePath ?? DEFAULT_CACHE_PATH);

  const rawList = [];
  if (value) rawList.push(value);
  if (Array.isArray(values)) rawList.push(...values);
  const items = [...new Set(rawList.map(v => String(v ?? '').trim()).filter(Boolean))].slice(0, MAX_BATCH_INDICATORS);
  if (!items.length) {
    throw Error('TI_INDICATOR_REQUIRED');
  }

  const abuseChKey = resolveEnvKey('ABUSECH_AUTH_KEY', { env, envPath }).value;
  const vtKey = resolveEnvKey('VIRUSTOTAL_API_KEY', { env, envPath }).value;
  const otxKey = resolveEnvKey('OTX_API_KEY', { env, envPath }).value;
  const urlscanKey = resolveEnvKey('URLSCAN_API_KEY', { env, envPath }).value;
  const nvdKey = resolveEnvKey('NVD_API_KEY', { env, envPath }).value;

  const allowTightWait = items.length <= 2 || urgent;
  const warnings = [];
  const results = [];

  for (const rawItem of items) {
    const type = explicitType || detectIndicatorType(rawItem);
    if (!type || type === 'ip') {
      results.push({
        value: rawItem,
        type: type || 'unknown',
        tiStatus: 'Unsupported',
        riskLevel: 'unknown',
        noteVi: type === 'ip' ? 'Dùng tool ti_check_ip cho địa chỉ IP.' : 'Không nhận diện được loại indicator (domain/dns/url/hash/cve/email).',
        providers: {}
      });
      continue;
    }

    const normalizedVal = type === 'cve' ? rawItem.toUpperCase() : (type === 'domain' || type === 'dns' || type === 'hash' || type === 'email' ? rawItem.toLowerCase().replace(/\.$/, '') : rawItem);
    let selected = Array.isArray(requestedProviders) && requestedProviders.length
      ? [...new Set(requestedProviders)]
      : defaultIndicatorProviders(type, { env, envPath, includeTightProviders });
    if (type === 'domain' && includeSubdomains && !selected.includes('crtsh')) {
      selected = [...selected, 'crtsh'];
    }

    const providerResults = {};
    const fallbacksUsed = [];
    // Instant local feed lookups (0 API quota!)
    if (type === 'cve' && cache?.getFeedMeta?.('cisa_kev')) {
      const hit = cache.lookupFeedItem('cisa_kev', normalizedVal);
      providerResults.cisa_kev = hit ? { ok: true, found: true, ...hit, source: 'local_feed' } : { ok: true, found: false, source: 'local_feed' };
    }
    if (type === 'url' && cache?.getFeedMeta?.('openphish')) {
      const hit = cache.lookupFeedItem('openphish', normalizedVal);
      if (hit) providerResults.openphish = { ok: true, found: true, ...hit, source: 'local_feed' };
    }

    const runIndProvider = async (pid, isFallbackFrom = null) => {
      const emailDomain = type === 'email' ? normalizedVal.split('@')[1] : normalizedVal;
      let res = null;
      if (pid === 'doh' && (type === 'domain' || type === 'dns' || type === 'email')) {
        const typesKey = Array.isArray(recordTypes) ? recordTypes.join(',').toUpperCase() : 'DEFAULT';
        res = await runGuardedProvider({
          cache, limiterKey: 'doh', cacheProvider: 'doh', cacheKey: `${emailDomain}|${typesKey}`, ttlMs: DEFAULT_TTLS.dns, refresh, allowStaleFallback,
          fn: () => queryDoh(emailDomain, { recordTypes, includeMailAuth: true, timeoutMs, fetchImpl })
        });
      } else if (pid === 'rdap' && type === 'domain') {
        res = await runGuardedProvider({
          cache, limiterKey: 'rdap', cacheProvider: 'rdap', cacheKey: normalizedVal, ttlMs: DEFAULT_TTLS.rdap, refresh, allowStaleFallback,
          fn: () => queryRdap(normalizedVal, { cache, timeoutMs, fetchImpl })
        });
      } else if (pid === 'crtsh' && type === 'domain') {
        res = await runGuardedProvider({
          cache, limiterKey: 'crtsh', cacheProvider: 'crtsh', cacheKey: normalizedVal, ttlMs: DEFAULT_TTLS.crtsh, refresh, allowStaleFallback,
          fn: () => queryCrtSh(normalizedVal, { timeoutMs, fetchImpl })
        });
      } else if (pid === 'hashlookup' && type === 'hash') {
        res = await runGuardedProvider({
          cache, limiterKey: 'hashlookup', cacheProvider: 'hashlookup', cacheKey: normalizedVal, ttlMs: DEFAULT_TTLS.hash, refresh, allowStaleFallback,
          fn: () => queryHashlookup(normalizedVal, { timeoutMs, fetchImpl })
        });
      } else if (pid === 'cymru_mhr' && type === 'hash') {
        res = await runGuardedProvider({
          cache, limiterKey: 'cymru_mhr', cacheProvider: 'cymru_mhr', cacheKey: normalizedVal, ttlMs: DEFAULT_TTLS.hash, refresh, allowStaleFallback,
          fn: () => queryCymruMhr(normalizedVal, { timeoutMs: Math.min(timeoutMs, 8000) })
        });
      } else if (pid === 'malwarebazaar' && type === 'hash') {
        if (!abuseChKey) { providerResults[pid] = { ok: false, skipped: true, errorCode: 'ABUSECH_AUTH_KEY_MISSING', message: 'Chưa cấu hình ABUSECH_AUTH_KEY.' }; return providerResults[pid]; }
        res = await runGuardedProvider({
          cache, limiterKey: 'malwarebazaar', cacheProvider: 'malwarebazaar', cacheKey: normalizedVal, ttlMs: DEFAULT_TTLS.hash, refresh, allowStaleFallback,
          fn: () => queryMalwareBazaar(normalizedVal, { apiKey: abuseChKey, timeoutMs, fetchImpl })
        });
      } else if (pid === 'threatfox' && (type === 'domain' || type === 'url' || type === 'hash')) {
        if (!abuseChKey) { providerResults[pid] = { ok: false, skipped: true, errorCode: 'ABUSECH_AUTH_KEY_MISSING', message: 'Chưa cấu hình ABUSECH_AUTH_KEY.' }; return providerResults[pid]; }
        res = await runGuardedProvider({
          cache, limiterKey: 'threatfox', cacheProvider: 'threatfox', cacheKey: `${type}:${normalizedVal}`, ttlMs: type === 'hash' ? DEFAULT_TTLS.hash : DEFAULT_TTLS.url, refresh, allowStaleFallback,
          fn: () => queryThreatFox(normalizedVal, { apiKey: abuseChKey, timeoutMs, fetchImpl })
        });
      } else if (pid === 'urlhaus' && (type === 'domain' || type === 'url')) {
        if (!abuseChKey) { providerResults[pid] = { ok: false, skipped: true, errorCode: 'ABUSECH_AUTH_KEY_MISSING', message: 'Chưa cấu hình ABUSECH_AUTH_KEY.' }; return providerResults[pid]; }
        res = await runGuardedProvider({
          cache, limiterKey: 'urlhaus', cacheProvider: 'urlhaus', cacheKey: `${type}:${normalizedVal}`, ttlMs: DEFAULT_TTLS.url, refresh, allowStaleFallback,
          fn: () => queryUrlhaus(normalizedVal, { kind: type, apiKey: abuseChKey, timeoutMs, fetchImpl })
        });
      } else if (pid === 'urlscan' && (type === 'domain' || type === 'url')) {
        res = await runGuardedProvider({
          cache, limiterKey: 'urlscan', cacheProvider: 'urlscan', cacheKey: `${type}:${normalizedVal}`, ttlMs: DEFAULT_TTLS.url, refresh, allowStaleFallback,
          fn: () => queryUrlscanSearch(normalizedVal, { kind: type, apiKey: urlscanKey, timeoutMs, fetchImpl })
        });
      } else if (pid === 'otx' && (type === 'domain' || type === 'url' || type === 'hash')) {
        res = await runGuardedProvider({
          cache, limiterKey: 'otx', cacheProvider: 'otx_ind', cacheKey: `${type}:${normalizedVal}`, ttlMs: type === 'hash' ? DEFAULT_TTLS.hash : DEFAULT_TTLS.ip_reputation, refresh, allowStaleFallback,
          fn: () => queryOtxIndicator(type, normalizedVal, { apiKey: otxKey, timeoutMs, fetchImpl })
        });
      } else if (pid === 'virustotal' && (type === 'domain' || type === 'url' || type === 'hash')) {
        if (!vtKey) { providerResults[pid] = { ok: false, skipped: true, errorCode: 'VIRUSTOTAL_API_KEY_MISSING', message: 'Chưa cấu hình VIRUSTOTAL_API_KEY. Chạy scripts/ti-setup.ps1 -KeyName VIRUSTOTAL_API_KEY.' }; return providerResults[pid]; }
        res = await runGuardedProvider({
          cache, limiterKey: 'virustotal', cacheProvider: 'vt_ind', cacheKey: `${type}:${normalizedVal}`, ttlMs: type === 'hash' ? DEFAULT_TTLS.hash : DEFAULT_TTLS.url, refresh, allowStaleFallback, waitForSlot: allowTightWait,
          fn: () => queryVirusTotalIndicator(type, normalizedVal, { apiKey: vtKey, timeoutMs, fetchImpl })
        });
      } else if (pid === 'epss' && type === 'cve') {
        res = await runGuardedProvider({
          cache, limiterKey: 'epss', cacheProvider: 'epss', cacheKey: normalizedVal, ttlMs: DEFAULT_TTLS.cve, refresh, allowStaleFallback,
          fn: () => queryEpss(normalizedVal, { timeoutMs, fetchImpl })
        });
      } else if (pid === 'nvd' && type === 'cve') {
        const policyOverride = nvdKey ? { minIntervalMs: 650, perMinute: 40 } : { minIntervalMs: 6500, perMinute: 8 };
        res = await runGuardedProvider({
          cache, limiterKey: 'nvd', cacheProvider: 'nvd', cacheKey: normalizedVal, ttlMs: DEFAULT_TTLS.cve, refresh, allowStaleFallback, policyOverride,
          fn: () => queryNvd(normalizedVal, { apiKey: nvdKey, timeoutMs, fetchImpl })
        });
      } else if (pid === 'xposedornot' && type === 'email') {
        res = await runGuardedProvider({
          cache, limiterKey: 'xposedornot', cacheProvider: 'xposedornot', cacheKey: normalizedVal, ttlMs: DEFAULT_TTLS.email, refresh, allowStaleFallback,
          fn: () => queryXposedOrNot(normalizedVal, { timeoutMs, fetchImpl })
        });
      } else if (pid === 'stopforumspam' && type === 'email') {
        res = await runGuardedProvider({
          cache, limiterKey: 'stopforumspam', cacheProvider: 'sfs_email', cacheKey: normalizedVal, ttlMs: DEFAULT_TTLS.email, refresh, allowStaleFallback,
          fn: () => queryStopForumSpam(normalizedVal, { kind: 'email', timeoutMs, fetchImpl })
        });
      }
      if (res) {
        if (res.staleFallback) warnings.push(`${pid}: dùng tạm cache cũ (${res.value.staleAgeHours}h trước) do ${res.value.fallbackReason}.`);
        else if (res.throttled) warnings.push(`${pid}: ${res.value.message}`);
        const val = isFallbackFrom ? { ...res.value, fallbackFor: isFallbackFrom } : res.value;
        providerResults[pid] = val;
        return val;
      }
      return null;
    };

    await Promise.all(selected.map(pid => runIndProvider(pid)));

    // Automatic failover swap for non-IP indicators when rate-limited/cooling/errored.
    if (allowFallback) {
      const chains = INDICATOR_FALLBACK_CHAINS[type] || {};
      for (const failedPid of selected) {
        const r = providerResults[failedPid];
        if (!isRecoverableFailure(r) || r?.staleFallback) continue;
        const chain = [...(chains[failedPid] || [])];
        if (urgent && ['domain', 'url', 'hash'].includes(type) && !chain.includes('virustotal')) {
          chain.push('virustotal');
        }
        for (const backupPid of chain) {
          if (providerResults[backupPid]) continue;
          if (backupPid === 'virustotal' && (!urgent || !vtKey)) continue;
          if (['malwarebazaar', 'threatfox', 'urlhaus'].includes(backupPid) && !abuseChKey) continue;
          const bRes = await runIndProvider(backupPid, failedPid);
          if (bRes?.ok) {
            fallbacksUsed.push({ from: failedPid, to: backupPid, reason: r.errorCode || 'FAILED' });
            warnings.push(`Failover (${type}): ${failedPid} (${r.errorCode || 'lỗi'}) → tự chuyển sang ${backupPid}.`);
            break;
          }
        }
      }
    }

    const verdict = summarizeIndicatorVerdict(type, providerResults);
    results.push({
      value: normalizedVal,
      type,
      providersUsed: selected,
      ...(fallbacksUsed.length ? { fallbacksUsed } : {}),
      ...verdict,
      providers: providerResults
    });
  }

  return {
    checked: results.length,
    warnings: [...new Set(warnings)],
    results
  };
}

export async function syncTiFeeds({ feeds = STATIC_FEED_IDS, force = false } = {}, deps = {}) {
  const fetchImpl = deps.fetchImpl ?? fetch;
  const cache = deps.cache ?? getSharedCache(deps.cachePath ?? DEFAULT_CACHE_PATH);
  return syncStaticFeeds({ feeds, force, cache, fetchImpl });
}

export function resultsToCsv(results = []) {
  const esc = v => {
    const s = String(v ?? '');
    return /[",\r\n]/.test(s) ? `"${s.replaceAll('"', '""')}"` : s;
  };
  const headers = [
    'IP nguồn', 'Phân loại IP', 'Threat Intelligence', 'Mức rủi ro',
    'AbuseIPDB Score', 'AbuseIPDB Reports', 'AbuseIPDB Categories',
    'GreyNoise', 'OTX Pulses', 'VT Malicious', 'CleanTalk', 'Open Ports (InternetDB)',
    'Country', 'ISP / Org', 'Hostname', 'Signals', 'Nhận định TI', 'AbuseIPDB Link'
  ];
  const rows = [headers.map(esc).join(',')];
  for (const r of results) {
    const a = r.providers?.abuseipdb;
    const gn = r.providers?.greynoise;
    const otx = r.providers?.otx;
    const vt = r.providers?.virustotal;
    const ct = r.providers?.cleantalk;
    const idb = r.providers?.internetdb;
    rows.push([
      r.ip,
      r.classification?.scope,
      r.tiStatus,
      r.riskLevel,
      a?.ok ? a.abuseConfidenceScore : '',
      a?.ok ? a.totalReports : '',
      a?.ok ? (a.categories || []).join('; ') : '',
      gn?.ok ? gn.statusLabel : (r.classification?.isPublic ? 'Not checked' : r.classification?.tiLabel),
      otx?.ok ? otx.pulseCount : '',
      vt?.ok ? vt.malicious : '',
      ct?.ok ? (ct.inAntispam ? 'Blacklisted' : ct.appears ? 'Historical' : 'Clean') : '',
      idb?.ok ? (idb.ports || []).join(';') : '',
      r.enrichment?.country || '',
      r.enrichment?.org || '',
      r.enrichment?.hostname || '',
      (r.signals || []).join(' | '),
      r.noteVi || '',
      r.links?.abuseipdb || ''
    ].map(esc).join(','));
  }
  return '\uFEFF' + rows.join('\r\n');
}
