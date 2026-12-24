import { isIP } from 'node:net';
import net from 'node:net';
import { DEFAULT_TTLS } from './ti-limiter.mjs';

const DEFAULT_HEADERS = {
  Accept: 'application/json',
  'User-Agent': 'siem-mcp-ti/2.0'
};

export const INDICATOR_TYPES = Object.freeze(['domain', 'dns', 'url', 'hash', 'cve', 'email']);
export const STATIC_FEED_IDS = Object.freeze(['cisa_kev', 'feodo_tracker', 'openphish', 'blocklist_de', 'tor_exits']);

const STATIC_FEED_SPECS = Object.freeze({
  cisa_kev: {
    id: 'cisa_kev',
    label: 'CISA Known Exploited Vulnerabilities (KEV)',
    url: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
    fallbackUrl: 'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json',
    ttlMs: DEFAULT_TTLS.feed_kev
  },
  feodo_tracker: {
    id: 'feodo_tracker',
    label: 'abuse.ch Feodo Tracker (Botnet C2 IP blocklist)',
    url: 'https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json',
    ttlMs: DEFAULT_TTLS.feed_feodo
  },
  openphish: {
    id: 'openphish',
    label: 'OpenPhish Community Feed (Phishing URLs)',
    url: 'https://openphish.com/feed.txt',
    ttlMs: DEFAULT_TTLS.feed_openphish
  },
  blocklist_de: {
    id: 'blocklist_de',
    label: 'Blocklist.de All Attackers (SSH/Mail/Apache/FTP, 48h)',
    url: 'https://lists.blocklist.de/lists/all.txt',
    ttlMs: DEFAULT_TTLS.feed_blocklist_de
  },
  tor_exits: {
    id: 'tor_exits',
    label: 'Tor Project Bulk Exit List',
    url: 'https://check.torproject.org/torbulkexitlist',
    ttlMs: DEFAULT_TTLS.feed_tor_exits
  }
});

function redact(text, secret) {
  let out = String(text || '');
  if (secret && secret.length >= 6) {
    out = out.split(secret).join('[REDACTED]');
  }
  return out.slice(0, 300);
}

export async function safeFetch(url, { method = 'GET', headers = {}, body = undefined, timeoutMs = 15000, fetchImpl = fetch, secret = '' } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      method,
      headers: { ...DEFAULT_HEADERS, ...headers },
      body,
      signal: controller.signal
    });
    const text = await res.text();
    let json = null;
    try { json = text ? JSON.parse(text) : null; } catch { json = null; }
    const rl = {
      limit: res.headers?.get?.('x-ratelimit-limit') ?? res.headers?.get?.('X-RateLimit-Limit') ?? undefined,
      remaining: res.headers?.get?.('x-ratelimit-remaining') ?? res.headers?.get?.('X-RateLimit-Remaining') ?? undefined,
      reset: res.headers?.get?.('x-ratelimit-reset') ?? res.headers?.get?.('X-RateLimit-Reset') ?? undefined
    };
    const rateLimit = Object.fromEntries(Object.entries(rl).filter(([, v]) => v !== undefined && v !== null && v !== ''));
    return {
      ok: res.ok,
      status: res.status,
      headers: res.headers,
      json,
      rawText: text,
      text: redact(text, secret),
      rateLimit: Object.keys(rateLimit).length ? rateLimit : undefined
    };
  } catch (err) {
    if (err?.name === 'AbortError') {
      return { ok: false, status: 0, errorCode: 'TI_PROVIDER_TIMEOUT', message: `Timeout sau ${timeoutMs}ms` };
    }
    return { ok: false, status: 0, errorCode: 'TI_PROVIDER_NETWORK_ERROR', message: redact(err?.message || 'Network error', secret) };
  } finally {
    clearTimeout(timer);
  }
}

export function detectIndicatorType(raw) {
  const s = String(raw || '').trim();
  if (!s) return null;
  if (/^CVE-\d{4}-\d{4,}$/i.test(s)) return 'cve';
  if (/^https?:\/\/\S+/i.test(s)) return 'url';
  if (/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(s)) return 'email';
  if (/^[a-fA-F0-9]{32}$/.test(s) || /^[a-fA-F0-9]{40}$/.test(s) || /^[a-fA-F0-9]{64}$/.test(s)) return 'hash';
  if (isIP(s)) return 'ip';
  if (/^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\.?$/.test(s)) return 'domain';
  return null;
}

export function detectHashAlgo(hash) {
  const s = String(hash || '').trim();
  if (/^[a-fA-F0-9]{32}$/.test(s)) return 'md5';
  if (/^[a-fA-F0-9]{40}$/.test(s)) return 'sha1';
  if (/^[a-fA-F0-9]{64}$/.test(s)) return 'sha256';
  return null;
}

function normalizeDomain(raw) {
  return String(raw || '').trim().toLowerCase().replace(/\.$/, '');
}

function base64UrlNoPad(str) {
  return Buffer.from(str, 'utf8').toString('base64').replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

// ---------- IP Enrichment Handlers (used by threat-intel.mjs) ----------

export async function queryInternetDb(ip, { timeoutMs, fetchImpl }) {
  const url = `https://internetdb.shodan.io/${encodeURIComponent(ip)}`;
  const res = await safeFetch(url, { timeoutMs, fetchImpl });
  if (res.status === 404) {
    return {
      ok: true,
      provider: 'internetdb',
      ports: [],
      cpes: [],
      hostnames: [],
      tags: [],
      vulns: [],
      statusLabel: 'No open ports indexed',
      sourceUrl: `https://www.shodan.io/host/${encodeURIComponent(ip)}`
    };
  }
  if (res.status === 429) {
    return { ok: false, fatal: 'RATE_LIMITED', status: 429, headers: res.headers, errorCode: 'INTERNETDB_RATE_LIMITED', message: 'Shodan InternetDB giới hạn tốc độ (HTTP 429).' };
  }
  if (!res.ok || !res.json) {
    return { ok: false, status: res.status, errorCode: res.errorCode || 'INTERNETDB_REQUEST_FAILED', message: res.message || res.text };
  }
  const d = res.json;
  const ports = Array.isArray(d.ports) ? d.ports.slice(0, 50) : [];
  const vulns = Array.isArray(d.vulns) ? d.vulns.slice(0, 30) : [];
  return {
    ok: true,
    provider: 'internetdb',
    ports,
    cpes: Array.isArray(d.cpes) ? d.cpes.slice(0, 20) : [],
    hostnames: Array.isArray(d.hostnames) ? d.hostnames.slice(0, 10) : [],
    tags: Array.isArray(d.tags) ? d.tags.slice(0, 15) : [],
    vulns,
    totalVulns: Array.isArray(d.vulns) ? d.vulns.length : 0,
    sourceUrl: `https://www.shodan.io/host/${encodeURIComponent(ip)}`
  };
}

export async function queryStopForumSpam(target, { kind = 'ip', timeoutMs, fetchImpl }) {
  const param = kind === 'email' ? 'email' : 'ip';
  const url = `https://api.stopforumspam.org/api?${param}=${encodeURIComponent(target)}&json`;
  const res = await safeFetch(url, { timeoutMs, fetchImpl });
  if (res.status === 429) {
    return { ok: false, fatal: 'RATE_LIMITED', status: 429, headers: res.headers, errorCode: 'STOPFORUMSPAM_RATE_LIMITED', message: 'StopForumSpam giới hạn tốc độ (HTTP 429).' };
  }
  const entry = res.json?.[param];
  if (!res.ok || !res.json?.success || !entry) {
    return { ok: false, status: res.status, errorCode: res.errorCode || 'STOPFORUMSPAM_REQUEST_FAILED', message: res.message || res.text };
  }
  return {
    ok: true,
    provider: 'stopforumspam',
    appears: Boolean(entry.appears),
    frequency: Number(entry.frequency ?? 0),
    confidence: Number(entry.confidence ?? 0),
    lastSeen: entry.lastseen || null,
    country: entry.country || null,
    asn: entry.asn || null,
    sourceUrl: kind === 'ip' ? `https://www.stopforumspam.com/ipcheck/${encodeURIComponent(target)}` : 'https://www.stopforumspam.com/search'
  };
}

export async function queryRipeStat(ip, { timeoutMs, fetchImpl }) {
  const url = `https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(ip)}`;
  const res = await safeFetch(url, { timeoutMs, fetchImpl });
  if (res.status === 429) {
    return { ok: false, fatal: 'RATE_LIMITED', status: 429, headers: res.headers, errorCode: 'RIPESTAT_RATE_LIMITED', message: 'RIPEstat giới hạn tốc độ (HTTP 429).' };
  }
  if (!res.ok || !res.json?.data) {
    return { ok: false, status: res.status, errorCode: res.errorCode || 'RIPESTAT_REQUEST_FAILED', message: res.message || res.text };
  }
  const d = res.json.data;
  const asns = Array.isArray(d.asns) ? d.asns.map(String) : [];
  return {
    ok: true,
    provider: 'ripestat',
    asns,
    prefix: d.prefix || null,
    sourceUrl: `https://stat.ripe.net/app/launchpad/${encodeURIComponent(ip)}`
  };
}

export async function queryIpWhois(ip, { timeoutMs = 10000, fetchImpl = fetch } = {}) {
  const url = `https://ipwho.is/${encodeURIComponent(ip)}`;
  const res = await safeFetch(url, { timeoutMs, fetchImpl });
  if (res.status === 429) {
    return { ok: false, fatal: 'RATE_LIMITED', status: 429, headers: res.headers, errorCode: 'IPWHOIS_RATE_LIMITED', message: 'ipwho.is giới hạn tốc độ (HTTP 429).' };
  }
  if (!res.ok || !res.json || res.json.success === false) {
    return { ok: false, status: res.status, errorCode: res.errorCode || 'IPWHOIS_REQUEST_FAILED', message: res.json?.message || res.message || res.text };
  }
  const d = res.json;
  const asnNum = d.connection?.asn ? `AS${d.connection.asn}` : null;
  const org = [asnNum, d.connection?.org || d.connection?.isp || ''].filter(Boolean).join(' ').trim() || null;
  return {
    ok: true,
    provider: 'ipwhois',
    country: d.country_code || null,
    countryName: d.country || null,
    region: d.region || null,
    city: d.city || null,
    org,
    asn: asnNum,
    isp: d.connection?.isp || null,
    domain: d.connection?.domain || null,
    timezone: d.timezone?.id || null,
    sourceUrl: `https://ipwho.is/${encodeURIComponent(ip)}`
  };
}

export async function queryIpApiCom(ip, { timeoutMs = 10000, fetchImpl = fetch } = {}) {
  // Note: free tier of ip-api.com is HTTP-only, 15 req/min max (guarded by ti-limiter at 14/min).
  const fields = 'status,message,countryCode,regionName,city,isp,org,as,reverse,proxy,hosting,mobile';
  const url = `http://ip-api.com/json/${encodeURIComponent(ip)}?fields=${fields}`;
  const res = await safeFetch(url, { timeoutMs, fetchImpl });
  if (res.status === 429) {
    return { ok: false, fatal: 'RATE_LIMITED', status: 429, headers: res.headers, errorCode: 'IPAPI_RATE_LIMITED', message: 'ip-api.com giới hạn tốc độ (HTTP 429 — 15 req/phút).' };
  }
  if (!res.ok || !res.json || res.json.status !== 'success') {
    return { ok: false, status: res.status, errorCode: res.errorCode || 'IPAPI_REQUEST_FAILED', message: res.json?.message || res.message || res.text };
  }
  const d = res.json;
  return {
    ok: true,
    provider: 'ipapi_com',
    country: d.countryCode || null,
    region: d.regionName || null,
    city: d.city || null,
    org: d.as || d.org || d.isp || null,
    isp: d.isp || null,
    hostname: d.reverse || null,
    isProxy: Boolean(d.proxy),
    isHosting: Boolean(d.hosting),
    isMobile: Boolean(d.mobile),
    sourceUrl: `http://ip-api.com/#${encodeURIComponent(ip)}`
  };
}

export async function queryProxyCheck(ip, { timeoutMs = 10000, fetchImpl = fetch } = {}) {
  const url = `https://proxycheck.io/v2/${encodeURIComponent(ip)}?vpn=1&asn=1&risk=1`;
  const res = await safeFetch(url, { timeoutMs, fetchImpl });
  if (res.status === 429) {
    return { ok: false, fatal: 'RATE_LIMITED', status: 429, headers: res.headers, errorCode: 'PROXYCHECK_RATE_LIMITED', message: 'proxycheck.io giới hạn tốc độ (HTTP 429 — 100/ngày).' };
  }
  const entry = res.json?.[ip];
  if (!res.ok || !entry || res.json?.status === 'denied' || res.json?.status === 'error') {
    const code = res.json?.status === 'denied' ? 'PROXYCHECK_RATE_LIMITED' : (res.errorCode || 'PROXYCHECK_REQUEST_FAILED');
    return {
      ok: false,
      ...(res.json?.status === 'denied' ? { fatal: 'RATE_LIMITED', status: 429 } : { status: res.status }),
      errorCode: code,
      message: res.json?.message || res.message || res.text
    };
  }
  const proxyFlag = String(entry.proxy || 'no').toLowerCase() === 'yes';
  const vpnType = entry.type || null;
  return {
    ok: true,
    provider: 'proxycheck',
    isProxy: proxyFlag,
    type: vpnType,
    isTor: String(vpnType || '').toLowerCase() === 'tor',
    risk: entry.risk !== undefined ? Number(entry.risk) : 0,
    country: entry.isocode || null,
    providerName: entry.provider || entry.organisation || null,
    asn: entry.asn || null,
    sourceUrl: `https://proxycheck.io/threats/${encodeURIComponent(ip)}`
  };
}

export async function queryCymruMhr(hashRaw, { timeoutMs = 8000 } = {}) {
  const algo = detectHashAlgo(hashRaw);
  if (!algo) {
    return { ok: false, skipped: true, provider: 'cymru_mhr', errorCode: 'HASH_FORMAT_INVALID', message: 'Hash phải là MD5 (32), SHA1 (40) hoặc SHA256 (64) hex.' };
  }
  const hash = String(hashRaw).trim().toLowerCase();
  return new Promise(resolve => {
    let settled = false;
    let buffer = '';
    const socket = net.createConnection({ host: 'hash.cymru.com', port: 43 });
    const done = val => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { socket.destroy(); } catch { /* ignore */ }
      resolve(val);
    };
    const timer = setTimeout(() => {
      done({ ok: false, status: 0, errorCode: 'CYMRU_MHR_TIMEOUT', message: `Timeout sau ${timeoutMs}ms khi nối hash.cymru.com:43.` });
    }, timeoutMs);
    socket.on('connect', () => {
      socket.write(`${hash}\r\n`);
    });
    socket.on('data', chunk => {
      buffer += chunk.toString('utf8');
    });
    socket.on('error', err => {
      done({ ok: false, status: 0, errorCode: 'CYMRU_MHR_ERROR', message: String(err?.message || 'TCP error').slice(0, 200) });
    });
    socket.on('end', () => {
      const line = buffer.split(/\r?\n/).map(s => s.trim()).find(s => s.toLowerCase().startsWith(hash));
      if (!line) {
        done({ ok: true, provider: 'cymru_mhr', found: false, detectionPct: null, lastSeen: null, sourceUrl: 'https://www.team-cymru.com/mhr' });
        return;
      }
      const parts = line.split(/\s+/);
      const ts = Number(parts[1]);
      const rawPct = parts[2];
      const noData = !rawPct || rawPct.toUpperCase() === 'NO_DATA';
      done({
        ok: true,
        provider: 'cymru_mhr',
        found: !noData,
        lastSeen: Number.isFinite(ts) && ts > 0 ? new Date(ts * 1000).toISOString() : null,
        detectionPct: noData ? null : Number(rawPct),
        sourceUrl: 'https://www.team-cymru.com/mhr'
      });
    });
  });
}

// ---------- DNS / Domain / Cert Handlers ----------

const DNS_TYPE_NUM = { A: 1, NS: 2, CNAME: 5, PTR: 12, MX: 15, TXT: 16, AAAA: 28 };

async function queryDohSingle(name, type, { timeoutMs, fetchImpl }) {
  const cfUrl = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
  let res = await safeFetch(cfUrl, { headers: { Accept: 'application/dns-json' }, timeoutMs, fetchImpl });
  let resolver = 'cloudflare';
  if (!res.ok || !res.json) {
    const gUrl = `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
    res = await safeFetch(gUrl, { headers: { Accept: 'application/dns-json' }, timeoutMs, fetchImpl });
    resolver = 'google';
  }
  if (!res.ok || !res.json) {
    return { ok: false, resolver, status: res.status, errorCode: res.errorCode || 'DOH_REQUEST_FAILED', message: res.message || res.text };
  }
  const expectedType = DNS_TYPE_NUM[type];
  const answers = (Array.isArray(res.json.Answer) ? res.json.Answer : [])
    .filter(a => !expectedType || a.type === expectedType || type === 'CNAME')
    .map(a => ({ data: String(a.data ?? '').replace(/^"|"$/g, ''), ttl: Number(a.TTL ?? 0), type: a.type }));
  return { ok: true, resolver, rcode: Number(res.json.Status ?? 0), answers };
}

export async function queryDoh(domainRaw, { recordTypes = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME'], includeMailAuth = true, timeoutMs = 10000, fetchImpl = fetch } = {}) {
  const domain = normalizeDomain(domainRaw);
  const types = [...new Set(recordTypes.map(t => String(t).toUpperCase()).filter(t => DNS_TYPE_NUM[t]))];
  if (!types.length) types.push('A', 'MX', 'NS', 'TXT');

  const records = {};
  let resolverUsed = 'cloudflare';
  let anyOk = false;
  await Promise.all(types.map(async t => {
    const r = await queryDohSingle(domain, t, { timeoutMs, fetchImpl });
    if (r.ok) {
      anyOk = true;
      resolverUsed = r.resolver;
      records[t] = r.answers.map(a => a.data).slice(0, 30);
    } else {
      records[t] = [];
    }
  }));

  let mailAuth = undefined;
  if (includeMailAuth) {
    const txtList = records.TXT || [];
    const spf = txtList.find(s => /^v=spf1\b/i.test(s)) || null;
    const dmarcRes = await queryDohSingle(`_dmarc.${domain}`, 'TXT', { timeoutMs, fetchImpl });
    const dmarc = dmarcRes.ok ? (dmarcRes.answers.map(a => a.data).find(s => /^v=DMARC1\b/i.test(s)) || null) : null;
    const dmarcPolicy = dmarc ? (dmarc.match(/\bp=([a-z]+)/i)?.[1]?.toLowerCase() || null) : null;
    mailAuth = { spf, dmarc, dmarcPolicy, hasSpf: Boolean(spf), hasDmarc: Boolean(dmarc) };
  }

  if (!anyOk) {
    return { ok: false, provider: 'doh', errorCode: 'DOH_ALL_FAILED', message: 'Không phân giải được DNS qua Cloudflare/Google DoH.' };
  }
  return {
    ok: true,
    provider: 'doh',
    domain,
    resolver: resolverUsed,
    records,
    mailAuth
  };
}

async function resolveRdapBaseUrl(domain, { cache, timeoutMs, fetchImpl }) {
  const bootstrapKey = 'iana:rdap:dns';
  let bootstrap = cache?.get('rdap_bootstrap', bootstrapKey)?.data;
  if (!bootstrap) {
    const res = await safeFetch('https://data.iana.org/rdap/dns.json', { timeoutMs, fetchImpl });
    if (!res.ok || !Array.isArray(res.json?.services)) {
      return null;
    }
    const map = {};
    for (const [tlds, urls] of res.json.services) {
      if (!Array.isArray(tlds) || !Array.isArray(urls) || !urls.length) continue;
      const base = urls.find(u => u.startsWith('https://')) || urls[0];
      for (const tld of tlds) map[String(tld).toLowerCase()] = base.endsWith('/') ? base : `${base}/`;
    }
    bootstrap = map;
    cache?.set('rdap_bootstrap', bootstrapKey, bootstrap, DEFAULT_TTLS.rdap_bootstrap);
  }
  const labels = domain.split('.');
  for (let i = 1; i < labels.length; i++) {
    const suffix = labels.slice(i).join('.').toLowerCase();
    if (bootstrap[suffix]) return bootstrap[suffix];
  }
  return null;
}

export async function queryRdap(domainRaw, { cache, timeoutMs = 12000, fetchImpl = fetch } = {}) {
  const domain = normalizeDomain(domainRaw);
  const baseUrl = await resolveRdapBaseUrl(domain, { cache, timeoutMs, fetchImpl });
  if (!baseUrl) {
    return { ok: false, skipped: true, provider: 'rdap', errorCode: 'RDAP_TLD_UNSUPPORTED', message: `TLD của ${domain} chưa có trong IANA RDAP bootstrap.` };
  }
  const url = `${baseUrl}domain/${encodeURIComponent(domain)}`;
  const res = await safeFetch(url, { headers: { Accept: 'application/rdap+json, application/json' }, timeoutMs, fetchImpl });
  if (res.status === 404) {
    return { ok: true, provider: 'rdap', domain, registered: false, status: [], sourceUrl: url };
  }
  if (res.status === 429) {
    return { ok: false, fatal: 'RATE_LIMITED', status: 429, headers: res.headers, errorCode: 'RDAP_RATE_LIMITED', message: 'RDAP registry giới hạn tốc độ (HTTP 429).' };
  }
  if (!res.ok || !res.json) {
    return { ok: false, status: res.status, errorCode: res.errorCode || 'RDAP_REQUEST_FAILED', message: res.message || res.text };
  }
  const d = res.json;
  const events = Array.isArray(d.events) ? d.events : [];
  const getEvt = name => events.find(e => e.eventAction === name)?.eventDate || null;
  const created = getEvt('registration');
  const updated = getEvt('last changed');
  const expires = getEvt('expiration');
  let ageDays = null;
  if (created) {
    const ms = Date.parse(created);
    if (Number.isFinite(ms)) ageDays = Math.floor((Date.now() - ms) / (24 * 3600 * 1000));
  }
  const registrarEntity = (Array.isArray(d.entities) ? d.entities : []).find(e => Array.isArray(e.roles) && e.roles.includes('registrar'));
  let registrar = null;
  if (registrarEntity?.vcardArray?.[1]) {
    const fn = registrarEntity.vcardArray[1].find(item => item[0] === 'fn');
    if (fn && typeof fn[3] === 'string') registrar = fn[3];
  }
  const nameservers = (Array.isArray(d.nameservers) ? d.nameservers : []).map(n => n.ldhName).filter(Boolean).slice(0, 10);
  return {
    ok: true,
    provider: 'rdap',
    domain,
    registered: true,
    created,
    updated,
    expires,
    ageDays,
    newlyRegistered: ageDays !== null && ageDays <= 30,
    registrar,
    statuses: Array.isArray(d.status) ? d.status.slice(0, 10) : [],
    nameservers,
    sourceUrl: url
  };
}

export async function queryCrtSh(domainRaw, { timeoutMs = 15000, fetchImpl = fetch } = {}) {
  const domain = normalizeDomain(domainRaw);
  const url = `https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`;
  const res = await safeFetch(url, { timeoutMs, fetchImpl });
  if (res.status === 429 || res.status === 503) {
    return { ok: false, fatal: 'RATE_LIMITED', status: res.status, headers: res.headers, errorCode: 'CRTSH_THROTTLED', message: `crt.sh đang quá tải hoặc giới hạn (HTTP ${res.status}).` };
  }
  if (!res.ok || !Array.isArray(res.json)) {
    return { ok: false, status: res.status, errorCode: res.errorCode || 'CRTSH_REQUEST_FAILED', message: res.message || res.text };
  }
  const subs = new Set();
  const issuers = new Set();
  let latestIssued = null;
  for (const row of res.json) {
    if (row.issuer_name) issuers.add(String(row.issuer_name).slice(0, 120));
    if (row.not_before && (!latestIssued || row.not_before > latestIssued)) latestIssued = row.not_before;
    const names = String(row.name_value || '').split(/\r?\n/);
    for (const n of names) {
      const cleaned = n.trim().toLowerCase().replace(/^\*\./, '');
      if (cleaned && (cleaned === domain || cleaned.endsWith(`.${domain}`))) subs.add(cleaned);
    }
  }
  return {
    ok: true,
    provider: 'crtsh',
    certCount: res.json.length,
    uniqueSubdomainCount: subs.size,
    subdomains: [...subs].sort().slice(0, 50),
    latestIssued,
    issuers: [...issuers].slice(0, 5),
    sourceUrl: `https://crt.sh/?q=%25.${encodeURIComponent(domain)}`
  };
}

// ---------- Hash / Malware / abuse.ch / URL Handlers ----------

export async function queryHashlookup(hash, { timeoutMs = 10000, fetchImpl = fetch } = {}) {
  const algo = detectHashAlgo(hash);
  if (!algo) {
    return { ok: false, skipped: true, provider: 'hashlookup', errorCode: 'HASH_FORMAT_INVALID', message: 'Hash phải là MD5 (32), SHA1 (40) hoặc SHA256 (64) hex.' };
  }
  const url = `https://hashlookup.circl.lu/lookup/${algo}/${encodeURIComponent(hash.toLowerCase())}`;
  const res = await safeFetch(url, { timeoutMs, fetchImpl });
  if (res.status === 404) {
    return { ok: true, provider: 'hashlookup', knownGood: false, trust: null, sourceUrl: url };
  }
  if (res.status === 429) {
    return { ok: false, fatal: 'RATE_LIMITED', status: 429, headers: res.headers, errorCode: 'HASHLOOKUP_RATE_LIMITED', message: 'CIRCL Hashlookup giới hạn tốc độ (HTTP 429).' };
  }
  if (!res.ok || !res.json) {
    return { ok: false, status: res.status, errorCode: res.errorCode || 'HASHLOOKUP_REQUEST_FAILED', message: res.message || res.text };
  }
  const d = res.json;
  return {
    ok: true,
    provider: 'hashlookup',
    knownGood: true,
    trust: d['hashlookup:trust'] ?? null,
    fileName: d.FileName || null,
    productName: d.ProductName || null,
    source: d.source || null,
    sourceUrl: url
  };
}

export async function queryMalwareBazaar(hash, { apiKey, timeoutMs = 15000, fetchImpl = fetch } = {}) {
  if (!apiKey) {
    return { ok: false, skipped: true, provider: 'malwarebazaar', errorCode: 'ABUSECH_AUTH_KEY_MISSING', message: 'Chưa cấu hình ABUSECH_AUTH_KEY (miễn phí tại auth.abuse.ch).' };
  }
  const url = 'https://mb-api.abuse.ch/api/v1/';
  const res = await safeFetch(url, {
    method: 'POST',
    headers: { 'Auth-Key': apiKey, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ query: 'get_info', hash }).toString(),
    timeoutMs,
    fetchImpl,
    secret: apiKey
  });
  if (res.status === 401 || res.status === 403) {
    return { ok: false, fatal: 'AUTH_ERROR', status: res.status, headers: res.headers, errorCode: 'ABUSECH_AUTH_FAILED', message: 'ABUSECH_AUTH_KEY không hợp lệ hoặc bị từ chối.' };
  }
  if (res.status === 429) {
    return { ok: false, fatal: 'RATE_LIMITED', status: 429, headers: res.headers, errorCode: 'MALWAREBAZAAR_RATE_LIMITED', message: 'MalwareBazaar giới hạn tốc độ (HTTP 429).' };
  }
  if (!res.ok || !res.json) {
    return { ok: false, status: res.status, errorCode: res.errorCode || 'MALWAREBAZAAR_REQUEST_FAILED', message: res.message || res.text };
  }
  if (res.json.query_status === 'hash_not_found') {
    return { ok: true, provider: 'malwarebazaar', found: false, sourceUrl: `https://bazaar.abuse.ch/sample/${encodeURIComponent(hash)}/` };
  }
  const d = Array.isArray(res.json.data) ? res.json.data[0] : null;
  if (!d) {
    return { ok: false, errorCode: 'MALWAREBAZAAR_QUERY_ERROR', message: String(res.json.query_status || 'Unknown error') };
  }
  return {
    ok: true,
    provider: 'malwarebazaar',
    found: true,
    signature: d.signature || null,
    fileType: d.file_type || null,
    fileName: d.file_name || null,
    firstSeen: d.first_seen || null,
    lastSeen: d.last_seen || null,
    tags: Array.isArray(d.tags) ? d.tags.slice(0, 10) : [],
    reporter: d.reporter || null,
    sourceUrl: `https://bazaar.abuse.ch/sample/${encodeURIComponent(d.sha256_hash || hash)}/`
  };
}

export async function queryThreatFox(term, { apiKey, timeoutMs = 15000, fetchImpl = fetch } = {}) {
  if (!apiKey) {
    return { ok: false, skipped: true, provider: 'threatfox', errorCode: 'ABUSECH_AUTH_KEY_MISSING', message: 'Chưa cấu hình ABUSECH_AUTH_KEY (miễn phí tại auth.abuse.ch).' };
  }
  const url = 'https://threatfox-api.abuse.ch/api/v1/';
  const res = await safeFetch(url, {
    method: 'POST',
    headers: { 'Auth-Key': apiKey, 'Content-Type': 'application/json' },
    body: JSON.stringify({ query: 'search_ioc', search_term: term }),
    timeoutMs,
    fetchImpl,
    secret: apiKey
  });
  if (res.status === 401 || res.status === 403) {
    return { ok: false, fatal: 'AUTH_ERROR', status: res.status, headers: res.headers, errorCode: 'ABUSECH_AUTH_FAILED', message: 'ABUSECH_AUTH_KEY không hợp lệ hoặc bị từ chối.' };
  }
  if (res.status === 429) {
    return { ok: false, fatal: 'RATE_LIMITED', status: 429, headers: res.headers, errorCode: 'THREATFOX_RATE_LIMITED', message: 'ThreatFox giới hạn tốc độ (HTTP 429).' };
  }
  if (!res.ok || !res.json) {
    return { ok: false, status: res.status, errorCode: res.errorCode || 'THREATFOX_REQUEST_FAILED', message: res.message || res.text };
  }
  if (res.json.query_status === 'no_result') {
    return { ok: true, provider: 'threatfox', found: false, matchCount: 0, matches: [], sourceUrl: 'https://threatfox.abuse.ch/browse/' };
  }
  const data = Array.isArray(res.json.data) ? res.json.data : [];
  return {
    ok: true,
    provider: 'threatfox',
    found: data.length > 0,
    matchCount: data.length,
    matches: data.slice(0, 5).map(m => ({
      ioc: m.ioc,
      iocType: m.ioc_type,
      threatType: m.threat_type,
      malware: m.malware_printable || m.malware,
      confidenceLevel: Number(m.confidence_level ?? 0),
      firstSeen: m.first_seen || null,
      tags: Array.isArray(m.tags) ? m.tags.slice(0, 6) : []
    })),
    sourceUrl: 'https://threatfox.abuse.ch/browse/'
  };
}

export async function queryUrlhaus(target, { kind = 'url', apiKey, timeoutMs = 15000, fetchImpl = fetch } = {}) {
  if (!apiKey) {
    return { ok: false, skipped: true, provider: 'urlhaus', errorCode: 'ABUSECH_AUTH_KEY_MISSING', message: 'Chưa cấu hình ABUSECH_AUTH_KEY (miễn phí tại auth.abuse.ch).' };
  }
  const endpoint = kind === 'domain' ? 'host/' : 'url/';
  const body = kind === 'domain' ? new URLSearchParams({ host: target }) : new URLSearchParams({ url: target });
  const res = await safeFetch(`https://urlhaus-api.abuse.ch/v1/${endpoint}`, {
    method: 'POST',
    headers: { 'Auth-Key': apiKey, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: body.toString(),
    timeoutMs,
    fetchImpl,
    secret: apiKey
  });
  if (res.status === 401 || res.status === 403) {
    return { ok: false, fatal: 'AUTH_ERROR', status: res.status, headers: res.headers, errorCode: 'ABUSECH_AUTH_FAILED', message: 'ABUSECH_AUTH_KEY không hợp lệ hoặc bị từ chối.' };
  }
  if (res.status === 429) {
    return { ok: false, fatal: 'RATE_LIMITED', status: 429, headers: res.headers, errorCode: 'URLHAUS_RATE_LIMITED', message: 'URLhaus giới hạn tốc độ (HTTP 429).' };
  }
  if (!res.ok || !res.json) {
    return { ok: false, status: res.status, errorCode: res.errorCode || 'URLHAUS_REQUEST_FAILED', message: res.message || res.text };
  }
  if (res.json.query_status === 'no_results') {
    return { ok: true, provider: 'urlhaus', found: false, sourceUrl: 'https://urlhaus.abuse.ch/browse/' };
  }
  return {
    ok: true,
    provider: 'urlhaus',
    found: true,
    urlStatus: res.json.url_status || null,
    threat: res.json.threat || null,
    dateAdded: res.json.date_added || null,
    urlCount: res.json.url_count !== undefined ? Number(res.json.url_count) : undefined,
    tags: Array.isArray(res.json.tags) ? res.json.tags.slice(0, 8) : [],
    sourceUrl: res.json.urlhaus_reference || 'https://urlhaus.abuse.ch/browse/'
  };
}

export async function queryUrlscanSearch(target, { kind = 'domain', apiKey = '', timeoutMs = 15000, fetchImpl = fetch } = {}) {
  const q = kind === 'domain' ? `domain:${target}` : `page.url:"${target.replaceAll('"', '')}"`;
  const headers = apiKey ? { 'API-Key': apiKey } : {};
  const url = `https://urlscan.io/api/v1/search/?q=${encodeURIComponent(q)}&size=5`;
  const res = await safeFetch(url, { headers, timeoutMs, fetchImpl, secret: apiKey });
  if (res.status === 401 || res.status === 403) {
    return { ok: false, fatal: 'AUTH_ERROR', status: res.status, headers: res.headers, errorCode: 'URLSCAN_AUTH_FAILED', message: 'URLSCAN_API_KEY không hợp lệ hoặc bị từ chối.' };
  }
  if (res.status === 429) {
    return { ok: false, fatal: 'RATE_LIMITED', status: 429, headers: res.headers, errorCode: 'URLSCAN_RATE_LIMITED', message: 'urlscan.io giới hạn tốc độ (HTTP 429).' };
  }
  if (!res.ok || !res.json) {
    return { ok: false, status: res.status, errorCode: res.errorCode || 'URLSCAN_REQUEST_FAILED', message: res.message || res.text };
  }
  const results = Array.isArray(res.json.results) ? res.json.results : [];
  return {
    ok: true,
    provider: 'urlscan',
    total: Number(res.json.total ?? results.length),
    scans: results.slice(0, 5).map(r => ({
      date: r.task?.time || null,
      pageUrl: r.page?.url || null,
      ip: r.page?.ip || null,
      asn: r.page?.asn || null,
      country: r.page?.country || null,
      malicious: Boolean(r.verdicts?.overall?.malicious),
      score: Number(r.verdicts?.overall?.score ?? 0),
      resultUrl: r.result || null
    })),
    sourceUrl: `https://urlscan.io/search/#${encodeURIComponent(q)}`
  };
}

// ---------- OTX & VirusTotal Multi-Indicator Handlers ----------

export async function queryOtxIndicator(type, value, { apiKey = '', timeoutMs = 15000, fetchImpl = fetch } = {}) {
  const sectionMap = { domain: 'domain', url: 'url', hash: 'file' };
  const section = sectionMap[type];
  if (!section) return { ok: false, skipped: true, errorCode: 'OTX_UNSUPPORTED_TYPE', message: `OTX chưa hỗ trợ loại ${type}.` };
  const headers = apiKey ? { 'X-OTX-API-KEY': apiKey } : {};
  const url = `https://otx.alienvault.com/api/v1/indicators/${section}/${encodeURIComponent(value)}/general`;
  const res = await safeFetch(url, { headers, timeoutMs, fetchImpl, secret: apiKey });
  if (res.status === 401 || res.status === 403) {
    return { ok: false, fatal: 'AUTH_ERROR', status: res.status, headers: res.headers, errorCode: 'OTX_AUTH_FAILED', message: 'OTX_API_KEY không hợp lệ.' };
  }
  if (res.status === 429) {
    return { ok: false, fatal: 'RATE_LIMITED', status: 429, headers: res.headers, errorCode: 'OTX_RATE_LIMITED', message: 'AlienVault OTX giới hạn tốc độ (HTTP 429).' };
  }
  if (!res.ok || !res.json) {
    return { ok: false, status: res.status, errorCode: res.errorCode || 'OTX_REQUEST_FAILED', message: res.message || res.text };
  }
  const d = res.json;
  const pulsesRaw = Array.isArray(d.pulse_info?.pulses) ? d.pulse_info.pulses : [];
  return {
    ok: true,
    provider: 'otx',
    pulseCount: Number(d.pulse_info?.count ?? pulsesRaw.length ?? 0),
    pulses: pulsesRaw.slice(0, 5).map(p => ({
      id: p.id,
      name: p.name,
      created: p.created,
      tags: Array.isArray(p.tags) ? p.tags.slice(0, 6) : []
    })),
    sourceUrl: `https://otx.alienvault.com/indicator/${section}/${encodeURIComponent(value)}`
  };
}

export async function queryVirusTotalIndicator(type, value, { apiKey = '', timeoutMs = 15000, fetchImpl = fetch } = {}) {
  if (!apiKey) {
    return { ok: false, skipped: true, provider: 'virustotal', errorCode: 'VIRUSTOTAL_API_KEY_MISSING', message: 'Chưa cấu hình VIRUSTOTAL_API_KEY. Chạy scripts/ti-setup.ps1 để nhập API key.' };
  }
  let url = '';
  let guiUrl = '';
  if (type === 'domain') {
    url = `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(value)}`;
    guiUrl = `https://www.virustotal.com/gui/domain/${encodeURIComponent(value)}`;
  } else if (type === 'hash') {
    url = `https://www.virustotal.com/api/v3/files/${encodeURIComponent(value)}`;
    guiUrl = `https://www.virustotal.com/gui/file/${encodeURIComponent(value)}`;
  } else if (type === 'url') {
    const id = base64UrlNoPad(value);
    url = `https://www.virustotal.com/api/v3/urls/${id}`;
    guiUrl = `https://www.virustotal.com/gui/url/${id}`;
  } else {
    return { ok: false, skipped: true, errorCode: 'VT_UNSUPPORTED_TYPE', message: `VT chưa hỗ trợ loại ${type}.` };
  }
  const res = await safeFetch(url, { headers: { 'x-apikey': apiKey }, timeoutMs, fetchImpl, secret: apiKey });
  if (res.status === 404) {
    return { ok: true, provider: 'virustotal', found: false, malicious: 0, suspicious: 0, harmless: 0, undetected: 0, sourceUrl: guiUrl };
  }
  if (res.status === 401 || res.status === 403) {
    return { ok: false, fatal: 'AUTH_ERROR', status: res.status, headers: res.headers, errorCode: 'VIRUSTOTAL_AUTH_FAILED', message: 'VIRUSTOTAL_API_KEY không hợp lệ hoặc bị từ chối.' };
  }
  if (res.status === 429) {
    return { ok: false, fatal: 'RATE_LIMITED', status: 429, headers: res.headers, errorCode: 'VIRUSTOTAL_RATE_LIMITED', message: 'Hết quota VirusTotal (4 req/phút hoặc 500 req/ngày).' };
  }
  if (!res.ok || !res.json?.data?.attributes) {
    return { ok: false, status: res.status, errorCode: res.errorCode || 'VIRUSTOTAL_REQUEST_FAILED', message: res.message || res.text };
  }
  const a = res.json.data.attributes;
  const stats = a.last_analysis_stats || {};
  return {
    ok: true,
    provider: 'virustotal',
    found: true,
    malicious: Number(stats.malicious ?? 0),
    suspicious: Number(stats.suspicious ?? 0),
    harmless: Number(stats.harmless ?? 0),
    undetected: Number(stats.undetected ?? 0),
    reputation: Number(a.reputation ?? 0),
    popularThreatLabel: a.popular_threat_classification?.suggested_threat_label || null,
    fileName: a.meaningful_name || null,
    registrar: a.registrar || null,
    categories: a.categories ? Object.values(a.categories).slice(0, 5) : undefined,
    sourceUrl: guiUrl
  };
}

// ---------- CVE & Email Handlers ----------

export async function queryEpss(cveRaw, { timeoutMs = 10000, fetchImpl = fetch } = {}) {
  const cve = String(cveRaw || '').trim().toUpperCase();
  const url = `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(cve)}`;
  const res = await safeFetch(url, { timeoutMs, fetchImpl });
  if (res.status === 429) {
    return { ok: false, fatal: 'RATE_LIMITED', status: 429, headers: res.headers, errorCode: 'EPSS_RATE_LIMITED', message: 'FIRST EPSS giới hạn tốc độ (HTTP 429).' };
  }
  if (!res.ok || !res.json) {
    return { ok: false, status: res.status, errorCode: res.errorCode || 'EPSS_REQUEST_FAILED', message: res.message || res.text };
  }
  const d = Array.isArray(res.json.data) ? res.json.data[0] : null;
  if (!d) {
    return { ok: true, provider: 'epss', found: false, epss: null, percentile: null, sourceUrl: `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(cve)}` };
  }
  return {
    ok: true,
    provider: 'epss',
    found: true,
    epss: Number(d.epss),
    percentile: Number(d.percentile),
    date: d.date || null,
    sourceUrl: `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(cve)}`
  };
}

export async function queryNvd(cveRaw, { apiKey = '', timeoutMs = 15000, fetchImpl = fetch } = {}) {
  const cve = String(cveRaw || '').trim().toUpperCase();
  const headers = apiKey ? { apiKey } : {};
  const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(cve)}`;
  const res = await safeFetch(url, { headers, timeoutMs, fetchImpl, secret: apiKey });
  if (res.status === 403 || res.status === 429) {
    return { ok: false, fatal: 'RATE_LIMITED', status: res.status, headers: res.headers, errorCode: 'NVD_RATE_LIMITED', message: 'NVD API giới hạn tốc độ (nên cấu hình NVD_API_KEY miễn phí).' };
  }
  if (!res.ok || !res.json) {
    return { ok: false, status: res.status, errorCode: res.errorCode || 'NVD_REQUEST_FAILED', message: res.message || res.text };
  }
  const item = res.json.vulnerabilities?.[0]?.cve;
  if (!item) {
    return { ok: true, provider: 'nvd', found: false, sourceUrl: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}` };
  }
  const cvss31 = item.metrics?.cvssMetricV31?.[0]?.cvssData;
  const cvss30 = item.metrics?.cvssMetricV30?.[0]?.cvssData;
  const cvss = cvss31 || cvss30 || null;
  const desc = (item.descriptions || []).find(x => x.lang === 'en')?.value || '';
  const cwes = (item.weaknesses || []).flatMap(w => (w.description || []).map(x => x.value)).filter(Boolean).slice(0, 5);
  return {
    ok: true,
    provider: 'nvd',
    found: true,
    published: item.published || null,
    lastModified: item.lastModified || null,
    vulnStatus: item.vulnStatus || null,
    cvssScore: cvss ? Number(cvss.baseScore) : null,
    cvssSeverity: cvss?.baseSeverity || null,
    cvssVector: cvss?.vectorString || null,
    cwes,
    description: desc.slice(0, 350),
    sourceUrl: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`
  };
}

export async function queryXposedOrNot(emailRaw, { timeoutMs = 12000, fetchImpl = fetch } = {}) {
  const email = String(emailRaw || '').trim().toLowerCase();
  const url = `https://api.xposedornot.com/v1/check-email/${encodeURIComponent(email)}`;
  const res = await safeFetch(url, { timeoutMs, fetchImpl });
  if (res.status === 404) {
    return { ok: true, provider: 'xposedornot', exposed: false, breachCount: 0, breaches: [], sourceUrl: 'https://xposedornot.com/' };
  }
  if (res.status === 429) {
    return { ok: false, fatal: 'RATE_LIMITED', status: 429, headers: res.headers, errorCode: 'XPOSEDORNOT_RATE_LIMITED', message: 'XposedOrNot giới hạn tốc độ (HTTP 429).' };
  }
  if (!res.ok || !res.json) {
    return { ok: false, status: res.status, errorCode: res.errorCode || 'XPOSEDORNOT_REQUEST_FAILED', message: res.message || res.text };
  }
  if (res.json.Error === 'Not found') {
    return { ok: true, provider: 'xposedornot', exposed: false, breachCount: 0, breaches: [], sourceUrl: 'https://xposedornot.com/' };
  }
  const breaches = Array.isArray(res.json.breaches?.[0]) ? res.json.breaches[0] : (Array.isArray(res.json.breaches) ? res.json.breaches.flat() : []);
  return {
    ok: true,
    provider: 'xposedornot',
    exposed: breaches.length > 0,
    breachCount: breaches.length,
    breaches: breaches.slice(0, 15),
    sourceUrl: 'https://xposedornot.com/'
  };
}

// ---------- Static Local Threat Feeds (SQLite-backed, 0 API keys) ----------

export async function syncStaticFeeds({ feeds = STATIC_FEED_IDS, force = false, cache, fetchImpl = fetch, timeoutMs = 25000 } = {}) {
  const selected = [...new Set((Array.isArray(feeds) && feeds.length ? feeds : STATIC_FEED_IDS).filter(f => STATIC_FEED_SPECS[f]))];
  const results = [];
  for (const feedId of selected) {
    const spec = STATIC_FEED_SPECS[feedId];
    const existing = cache.getFeedMeta(feedId);
    if (!force && existing && !existing.expired) {
      results.push({ feedId, status: 'cached', ...existing });
      continue;
    }
    let res = await safeFetch(spec.url, { timeoutMs, fetchImpl });
    let sourceUrlUsed = spec.url;
    if (!res.ok && spec.fallbackUrl) {
      const fb = await safeFetch(spec.fallbackUrl, { timeoutMs, fetchImpl });
      if (fb.ok) {
        res = fb;
        sourceUrlUsed = spec.fallbackUrl;
      }
    }
    if (!res.ok) {
      results.push({ feedId, status: 'error', errorCode: res.errorCode || `HTTP_${res.status}`, message: res.message || res.text, existing });
      continue;
    }
    try {
      if (feedId === 'cisa_kev') {
        const vulns = Array.isArray(res.json?.vulnerabilities) ? res.json.vulnerabilities : [];
        const entries = vulns.filter(v => v.cveID).map(v => [v.cveID.toUpperCase(), {
          vendorProject: v.vendorProject,
          product: v.product,
          vulnerabilityName: v.vulnerabilityName,
          dateAdded: v.dateAdded,
          dueDate: v.dueDate,
          knownRansomwareCampaignUse: v.knownRansomwareCampaignUse
        }]);
        const saved = cache.replaceFeed(feedId, entries, spec.ttlMs, { catalogVersion: res.json?.catalogVersion || null, sourceUrl: sourceUrlUsed });
        results.push({ feedId, status: 'synced', sourceUrl: sourceUrlUsed, ...saved });
      } else if (feedId === 'feodo_tracker') {
        const rows = Array.isArray(res.json) ? res.json : [];
        const entries = rows.filter(r => r.ip_address).map(r => [r.ip_address, {
          malware: r.malware,
          status: r.status,
          port: r.port,
          firstSeen: r.first_seen,
          lastOnline: r.last_online,
          hostname: r.hostname || null
        }]);
        const saved = cache.replaceFeed(feedId, entries, spec.ttlMs, {});
        results.push({ feedId, status: 'synced', ...saved });
      } else if (feedId === 'openphish') {
        const lines = String(res.rawText || '').split(/\r?\n/).map(s => s.trim()).filter(s => /^https?:\/\//i.test(s));
        const seen = new Set();
        const entries = [];
        for (const u of lines) {
          const key = u.toLowerCase();
          if (seen.has(key)) continue;
          seen.add(key);
          entries.push([key, { url: u }]);
        }
        const saved = cache.replaceFeed(feedId, entries, spec.ttlMs, {});
        results.push({ feedId, status: 'synced', ...saved });
      } else if (feedId === 'blocklist_de') {
        const lines = String(res.rawText || '').split(/\r?\n/).map(s => s.trim()).filter(s => isIP(s) > 0);
        const seen = new Set();
        const entries = [];
        for (const ip of lines) {
          if (seen.has(ip)) continue;
          seen.add(ip);
          entries.push([ip, { source: 'blocklist.de', window: '48h' }]);
        }
        const saved = cache.replaceFeed(feedId, entries, spec.ttlMs, { sourceUrl: sourceUrlUsed });
        results.push({ feedId, status: 'synced', ...saved });
      } else if (feedId === 'tor_exits') {
        const lines = String(res.rawText || '').split(/\r?\n/).map(s => s.trim()).filter(s => isIP(s) > 0);
        const seen = new Set();
        const entries = [];
        for (const ip of lines) {
          if (seen.has(ip)) continue;
          seen.add(ip);
          entries.push([ip, { source: 'torproject.org', type: 'exit_node' }]);
        }
        const saved = cache.replaceFeed(feedId, entries, spec.ttlMs, { sourceUrl: sourceUrlUsed });
        results.push({ feedId, status: 'synced', ...saved });
      }
    } catch (err) {
      results.push({ feedId, status: 'error', errorCode: 'FEED_PARSE_FAILED', message: String(err?.message || err) });
    }
  }
  return { feeds: results, allFeeds: cache.listFeeds() };
}
