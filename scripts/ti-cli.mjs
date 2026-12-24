#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  ALL_PROVIDER_IDS,
  checkCidr,
  checkIndicators,
  checkIps,
  classifyIp,
  clearTiCooldown,
  createTiCache,
  DEFAULT_CACHE_PATH,
  extractIpsFromText,
  getTiStatus,
  resultsToCsv,
  STATIC_FEED_IDS,
  syncTiFeeds
} from '../src/threat-intel.mjs';

function parseArgs(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('--')) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    } else {
      positional.push(arg);
    }
  }
  return { cmd: positional[0] || 'help', rest: positional.slice(1), flags };
}

function printHelp() {
  console.log(`SOC Threat Intelligence CLI (siem-mcp)

Cach dung:
  node scripts/ti-cli.mjs status [--json]
  node scripts/ti-cli.mjs quota
  node scripts/ti-cli.mjs cooldown-clear [provider|all]
  node scripts/ti-cli.mjs sync-feeds [--feeds cisa_kev,feodo_tracker,openphish] [--force]
  node scripts/ti-cli.mjs check <ip1> [ip2 ...] [options]
  node scripts/ti-cli.mjs check --file <path> [options]
  node scripts/ti-cli.mjs indicator <value1> [value2 ...] [--type domain|dns|url|hash|cve|email] [--providers a,b] [--subdomains] [--tight] [--urgent] [--refresh] [--json]
  node scripts/ti-cli.mjs cidr <cidr> [--days 90] [--refresh]
  node scripts/ti-cli.mjs extract --file <path>
  node scripts/ti-cli.mjs cache-clear

Tuy chon cho lenh check:
  --file <path>           Doc file text/csv/log/json va tu dong trich xuat IP duy nhat
  --out <path>            Ghi ket qua ra file (.csv hoac .json)
  --providers a,b,c       Danh sach nguon: ${ALL_PROVIDER_IDS.join(', ')}
  --tight                 Cho phep bat VirusTotal/GreyNoise trong tap mac dinh (ton quota!)
  --urgent                Che do khan cap: tu dong cuu ho bang VirusTotal neu nguon chinh bi limit
  --no-fallback           Tat tu dong chuyen nguon du phong khi bi limit
  --exclude ip1,ip2       Danh sach IP can loai tru
  --days <n>              Khoang thoi gian AbuseIPDB (mac dinh 90, toi da 365)
  --verbose               Kem chi tiet nhom & binh luan bao cao gan nhat cua AbuseIPDB
  --refresh               Bo qua cache SQLite, goi API moi
  --concurrency <n>       So IP xu ly song song (mac dinh 3)
  --max-ips <n>           Gioi han so IP toi da (mac dinh 100, toi da 500)
  --json                  In toan bo JSON ra stdout
`);
}

function printTable(response) {
  console.log(`Nguon su dung: ${response.providersUsed.join(', ')}`);
  console.log(`Thong ke: checked=${response.stats.checked} (public=${response.stats.publicIps}, nonPublic=${response.stats.nonPublicIps}, cacheHits=${response.stats.cacheHits}, staleFallbacks=${response.stats.staleFallbacks ?? 0}, fallbacks=${response.stats.fallbackCalls ?? 0}, apiCalls=${response.stats.apiCalls}, throttled=${response.stats.throttledSkips ?? 0})`);
  if (response.warnings?.length) {
    console.log('\nCanh bao:');
    for (const w of response.warnings) console.log(`  - ${w}`);
  }
  console.log('\nKet qua chi tiet:');
  const pad = (s, n) => String(s ?? '').slice(0, n).padEnd(n);
  console.log([
    pad('IP', 16),
    pad('TI Status', 28),
    pad('Abuse', 10),
    pad('Ports', 14),
    pad('OTX', 5),
    pad('CC', 4),
    'ISP / Org'
  ].join(' | '));
  console.log('-'.repeat(115));
  for (const r of response.results) {
    const a = r.providers.abuseipdb;
    const abuseStr = a?.ok ? `${a.abuseConfidenceScore}%/${a.totalReports}` : (a?.skipped ? 'skip' : (r.classification.isPublic ? 'err' : '-'));
    const portsStr = r.providers.internetdb?.ok ? (r.providers.internetdb.ports?.slice(0, 4).join(',') || 'none') : '-';
    const otxStr = r.providers.otx?.ok ? String(r.providers.otx.pulseCount) : '-';
    console.log([
      pad(r.ip, 16),
      pad(r.tiStatus, 28),
      pad(abuseStr, 10),
      pad(portsStr, 14),
      pad(otxStr, 5),
      pad(r.enrichment.country || '-', 4),
      String(r.enrichment.org || '').slice(0, 40)
    ].join(' | '));
  }
  if (response.reportSummary) {
    console.log(`\nTom tat (${response.reportSummary.checkedAtGmt7}):`);
    for (const [k, v] of Object.entries(response.reportSummary.tiStatusCounts)) {
      console.log(`  - ${k}: ${v} IP`);
    }
  }
}

async function main() {
  const { cmd, rest, flags } = parseArgs(process.argv.slice(2));

  if (cmd === 'status') {
    const st = getTiStatus();
    if (flags.json) {
      console.log(JSON.stringify(st, null, 2));
      return;
    }
    console.log(`File cau hinh: ${st.envPath}`);
    console.log(`Cache SQLite:  ${st.cache.path} (${st.cache.totalEntries ?? 0} entries)`);
    console.log('\nTrang thai cac nguon IP Threat Intelligence:');
    for (const p of st.providers) {
      const modeTag = p.mode === 'on_demand' ? '[on-demand]' : (p.mode === 'auto' ? '[auto]     ' : '[optional] ');
      const state = !p.envKey
        ? 'SAN SANG (khong can key)'
        : (p.configured ? `DA CAU HINH [${p.keySource}] ${p.keyPreview}` : (p.keyRequired ? 'CHUA CAU HINH (can API key)' : 'SAN SANG (chua nhap key tuy chon)'));
      console.log(`  - ${p.id.padEnd(14)} ${modeTag} ${state}`);
    }
    if (st.extraKeys?.length) {
      console.log('\nKey bo sung da cau hinh:');
      for (const k of st.extraKeys) {
        console.log(`  - ${k.envKey.padEnd(18)} DA CAU HINH [${k.keySource}] ${k.keyPreview} — ${k.label}`);
      }
    }
    if (st.activeCooldowns?.length) {
      console.log('\nNguon dang tam nghi (cooldown):');
      for (const cd of st.activeCooldowns) {
        console.log(`  - ${cd.provider}: con ${cd.remainingSec}s (${cd.reason})`);
      }
    }
    if (st.feeds?.length) {
      console.log('\nLocal static feeds:');
      for (const f of st.feeds) {
        console.log(`  - ${f.feedId}: ${f.entryCount} entries (expired=${f.expired})`);
      }
    } else {
      console.log(`\nLocal static feeds: chua dong bo (${STATIC_FEED_IDS.join(', ')})`);
    }
    console.log(`\n${st.setupHint}`);
    return;
  }

  if (cmd === 'quota') {
    const st = getTiStatus();
    if (flags.json) {
      console.log(JSON.stringify(st.quotas, null, 2));
      return;
    }
    console.log('Quota & rate-limit hien tai (luu ben vung trong SQLite):');
    for (const [pid, q] of Object.entries(st.quotas || {})) {
      const parts = [];
      if (q.limits?.perMinute) parts.push(`min=${q.used.minute}/${q.limits.perMinute}`);
      if (q.limits?.perHour) parts.push(`hr=${q.used.hour}/${q.limits.perHour}`);
      if (q.limits?.perDay) parts.push(`day=${q.used.day}/${q.limits.perDay}`);
      if (q.limits?.perWeek) parts.push(`wk=${q.used.week}/${q.limits.perWeek}`);
      const cd = q.cooldownActive ? ` [COOLDOWN ${q.cooldownRemainingSec}s]` : '';
      console.log(`  - ${pid.padEnd(16)} ${parts.join('  ')}${cd}`);
    }
    return;
  }

  if (cmd === 'cooldown-clear') {
    const target = rest[0] && rest[0] !== 'all' ? rest[0] : null;
    const res = clearTiCooldown({ provider: target });
    console.log(`Da xoa ${res.cleared} cooldown (${res.provider}).`);
    return;
  }

  if (cmd === 'sync-feeds') {
    const feeds = typeof flags.feeds === 'string' ? flags.feeds.split(',').map(s => s.trim()).filter(Boolean) : STATIC_FEED_IDS;
    const res = await syncTiFeeds({ feeds, force: Boolean(flags.force) });
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  if (cmd === 'cache-clear') {
    const cache = createTiCache(DEFAULT_CACHE_PATH);
    const res = cache.clear();
    cache.close();
    console.log(`Da xoa ${res.deleted} ban ghi cache trong ${DEFAULT_CACHE_PATH}.`);
    return;
  }

  if (cmd === 'extract') {
    if (!flags.file) {
      console.error('Thieu --file <path>');
      process.exit(1);
    }
    const content = readFileSync(resolve(flags.file), 'utf8');
    const ips = extractIpsFromText(content);
    const summary = ips.map(ip => ({ ip, ...classifyIp(ip) }));
    if (flags.json) {
      console.log(JSON.stringify(summary, null, 2));
    } else {
      console.log(`Tim thay ${ips.length} IP duy nhat:`);
      for (const s of summary) {
        console.log(`  ${s.ip.padEnd(18)} ${s.scope.padEnd(14)} ${s.notes.join(' | ')}`);
      }
    }
    return;
  }

  if (cmd === 'cidr') {
    const cidr = rest[0];
    if (!cidr) {
      console.error('Thieu tham so CIDR (vi du: node scripts/ti-cli.mjs cidr 115.76.50.0/24)');
      process.exit(1);
    }
    const res = await checkCidr({ cidr, maxAgeInDays: flags.days ? Number(flags.days) : 90, refresh: Boolean(flags.refresh) });
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  if (cmd === 'indicator') {
    if (!rest.length) {
      console.error('Nhap it nhat 1 indicator (domain/dns/url/hash/cve/email).');
      process.exit(1);
    }
    const res = await checkIndicators({
      values: rest,
      type: typeof flags.type === 'string' ? flags.type : undefined,
      providers: typeof flags.providers === 'string' ? flags.providers.split(',').map(s => s.trim()).filter(Boolean) : undefined,
      includeSubdomains: Boolean(flags.subdomains),
      includeTightProviders: Boolean(flags.tight),
      urgent: Boolean(flags.urgent),
      allowFallback: !flags['no-fallback'],
      refresh: Boolean(flags.refresh)
    });
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  if (cmd === 'check') {
    let text = '';
    if (flags.file) {
      const p = resolve(flags.file);
      if (!existsSync(p)) {
        console.error(`Khong tim thay file: ${p}`);
        process.exit(1);
      }
      text = readFileSync(p, 'utf8');
    }
    if (!rest.length && !text) {
      console.error('Nhap it nhat 1 IP hoac truyen --file <path>.');
      process.exit(1);
    }
    const input = {
      ips: rest.length ? rest : undefined,
      text: text || undefined,
      excludeIps: typeof flags.exclude === 'string' ? flags.exclude.split(',').map(s => s.trim()).filter(Boolean) : undefined,
      providers: typeof flags.providers === 'string' ? flags.providers.split(',').map(s => s.trim()).filter(Boolean) : undefined,
      includeTightProviders: Boolean(flags.tight),
      urgent: Boolean(flags.urgent),
      allowFallback: !flags['no-fallback'],
      maxAgeInDays: flags.days ? Number(flags.days) : 90,
      verbose: Boolean(flags.verbose),
      refresh: Boolean(flags.refresh),
      concurrency: flags.concurrency ? Number(flags.concurrency) : 3,
      maxIps: flags['max-ips'] ? Number(flags['max-ips']) : 100
    };
    const res = await checkIps(input);
    if (flags.out) {
      const outPath = resolve(flags.out);
      if (outPath.toLowerCase().endsWith('.csv')) {
        writeFileSync(outPath, resultsToCsv(res.results), 'utf8');
      } else {
        writeFileSync(outPath, JSON.stringify(res, null, 2), 'utf8');
      }
      console.log(`Da xuat ket qua ra: ${outPath}`);
    }
    if (flags.json) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      printTable(res);
    }
    return;
  }

  printHelp();
}

main().catch(err => {
  console.error('Loi:', err?.message || err);
  process.exit(1);
});
