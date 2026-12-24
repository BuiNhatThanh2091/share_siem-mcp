import {DatabaseSync} from 'node:sqlite';
import {mkdirSync} from 'node:fs';
import {readdir, readFile, lstat, realpath} from 'node:fs/promises';
import {resolve, relative, extname, sep} from 'node:path';
import {fileURLToPath, pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';

const DEFAULT_CASE_ROOT = fileURLToPath(new URL('../../Case_mau/', import.meta.url));
const SUPPORTED_EXT = new Set(['.txt', '.md', '.log', '.json', '.csv']);
const COOLDOWN_MS = 24 * 60 * 60 * 1000;
const DAY_MS = 24 * 60 * 60 * 1000;

const TACTIC_PATTERNS = [
  ['ad_gpo', /\b(?:gpo|group policy|startup\/logon script|domain controller|ntds|dcsync|golden ticket|kerberoast|as-?rep|krbtgt|bloodhound|sharphound)\b/i],
  ['identity', /\b(?:kerberos|ntlm|ldap|pass-?the-?(?:hash|ticket)|brute ?force|password spray|account creat|privilege|admin|sudo|ssh authorized_keys|pam|oauth|saml|mfa|logon)\b/i],
  ['lateral', /\b(?:lateral|smb|psexec|wmiexec|winrm|rdp|ssh|dcom|admin\$|c\$|rpc|remote service)\b/i],
  ['execution', /\b(?:powershell|cmd\.exe|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|lolbin|tmux|screen|whoami|encoded|base64|curl|wget|bash -c|python|perl\.exe|script)\b/i],
  ['persistence', /\b(?:scheduled task|schtasks|registry|run key|service install|autorun|cron|startup|systemd|backdoor|webshell|authorized_keys)\b/i],
  ['evasion', /\b(?:tamper|disable|defender|edr|amsi|etw|clear.*log|event ?log.*clear|wevtutil|timestomp|obfuscat|bypass|suspicious|anomal|unknown executable)\b/i],
  ['web_app', /\b(?:sql ?i|xss|rce|lfi|rfi|ssrf|xxe|waf|f5|web proxy|webshell|path traversal|command injection|deserial|upload|scanner|nikto|sqlmap|nuclei)\b/i],
  ['malware_c2', /\b(?:malware|trojan|ransom|beacon|c2|command and control|cobalt|metasploit|mimikatz|threat detected|amp|exfil|tunnel|dns|reverse shell)\b/i],
  ['cloud', /\b(?:aws|azure|gcp|iam|s3|cloudtrail|entra|o365|m365|container|kubernetes|k8s|docker|pod)\b/i],
];

const ENTITY_SHAPES = [
  ['web_proxy', /\b(?:proxy|wsa|waf|f5|http|url|uri|sql|xss|rce|ssrf|webshell|web)\b/i],
  ['identity_ad', /\b(?:ad|gpo|kerberos|ntlm|ldap|account|user|logon|password|mfa|oauth|saml)\b/i],
  ['linux_host', /\b(?:linux|root|ssh|tmux|screen|sudo|cron|bash|systemd|authorized_keys|elf)\b/i],
  ['windows_proc', /\b(?:powershell|cmd|exe|dll|wmi|registry|service|schtasks|sysmon|process|system|winrm)\b/i],
  ['network_flow', /\b(?:smb|rdp|dns|firewall|inbound|outbound|port|scan|lateral|country|traffic|flow)\b/i],
  ['cloud_iam', /\b(?:cloud|aws|azure|gcp|iam|k8s|docker|container|m365|o365)\b/i],
];

const STOPWORDS = new Set([
  'the', 'and', 'for', 'from', 'with', 'via', 'was', 'has', 'have', 'are', 'is', 'in', 'on', 'at', 'to', 'of', 'by', 'or', 'an', 'a',
  'case', 'alert', 'anomaly', 'rule', 'detected', 'detects', 'possible', 'potentially', 'updated', 'user', 'host', 'ip', 'ips',
  'process', 'name', 'source', 'destination', 'src', 'dst', 'event', 'containing', 'success', 'audit', 'multiple', 'txt', 'md',
]);

const SEVERITY_MAP = {low: 1, medium: 2, high: 3, critical: 4};

function hash16(value) {
  return createHash('sha256').update(String(value)).digest('hex').slice(0, 16);
}

export function normalizeTitle(raw = '') {
  return String(raw)
    .replace(/\[(?:case|anomaly|updated|new|hcr|rf|low|medium|high|critical|[a-z0-9_]{2,10})\]/gi, ' ')
    .replace(/#\s*\d+/g, ' ')
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b/g, ' <ip> ')
    .replace(/\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}\b/gi, ' <ip6> ')
    .replace(/\b[0-9a-f]{32,64}\b/gi, ' <hash> ')
    .replace(/\b\d{4}-\d{2}-\d{2}[t ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?z?\b/gi, ' <ts> ')
    .replace(/\b(?:user|account|src|dst|host|ip|port|pid|process(?:\s+parent)?\s+name)\s*[:=]?\s*[\w\\/.@-]+/gi, ' ')
    .replace(/\b\d{2,}\b/g, ' <n> ')
    .replace(/[^a-zA-Z0-9\u00C0-\u024F\u1E00-\u1EFF ]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase();
}

export function tokenize(text = '') {
  return [...new Set(
    normalizeTitle(text)
      .split(/\s+/)
      .filter(tok => tok.length >= 2 && !STOPWORDS.has(tok) && !/^<[a-z0-9]+>$/.test(tok))
  )];
}

export function inferTactics(text = '') {
  const hits = [];
  for (const [name, re] of TACTIC_PATTERNS) {
    if (re.test(text)) hits.push(name);
  }
  return hits;
}

export function inferEntityShape(text = '') {
  for (const [name, re] of ENTITY_SHAPES) {
    if (re.test(text)) return name;
  }
  return 'generic';
}

export function ruleSignature(title = '', sourceHint = '') {
  const tokens = tokenize(title).slice(0, 8);
  const key = tokens.length ? tokens.sort().join(' ') : normalizeTitle(title).slice(0, 80) || 'unknown';
  return {key, id: hash16(key), entityShape: inferEntityShape(`${title} ${sourceHint}`)};
}

function normalizeSeverity(value) {
  if (typeof value === 'number' && Number.isFinite(value)) return Math.max(0, Math.min(4, value));
  return SEVERITY_MAP[String(value ?? '').trim().toLowerCase()] ?? 0;
}

function parseTimestamp(value) {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  const parsed = Date.parse(String(value ?? ''));
  return Number.isFinite(parsed) ? parsed : 0;
}

function compactText(value, max = 240) {
  const s = String(value ?? '').replace(/\s+/g, ' ').trim();
  return s.length > max ? s.slice(0, max) : s;
}

function openDb(dbPath) {
  const url = dbPath
    ? pathToFileURL(resolve(dbPath))
    : process.env.SIEM_HUNT_DB
      ? pathToFileURL(resolve(process.env.SIEM_HUNT_DB))
      : new URL('../data/hunt-index.sqlite', import.meta.url);
  const resolvedPath = fileURLToPath(url);
  mkdirSync(resolve(resolvedPath, '..'), {recursive: true});
  const db = new DatabaseSync(resolvedPath);
  db.exec(`
    PRAGMA busy_timeout=5000;
    PRAGMA journal_mode=WAL;
    CREATE TABLE IF NOT EXISTS seen_items (
      item_key TEXT PRIMARY KEY,
      source TEXT NOT NULL,
      tenant TEXT NOT NULL,
      item_id TEXT NOT NULL,
      title TEXT NOT NULL,
      sig_id TEXT NOT NULL,
      sig_key TEXT NOT NULL,
      entity_shape TEXT NOT NULL,
      tactics_json TEXT NOT NULL,
      tags_json TEXT NOT NULL,
      severity INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT '',
      verdict TEXT NOT NULL DEFAULT '',
      alert_count INTEGER NOT NULL DEFAULT 1,
      has_raw_ref INTEGER NOT NULL DEFAULT 0,
      has_description INTEGER NOT NULL DEFAULT 0,
      has_cmd_or_hash INTEGER NOT NULL DEFAULT 0,
      is_noise INTEGER NOT NULL DEFAULT 0,
      event_ts INTEGER NOT NULL DEFAULT 0,
      first_seen INTEGER NOT NULL,
      last_seen INTEGER NOT NULL,
      last_shown INTEGER NOT NULL DEFAULT 0,
      state TEXT NOT NULL DEFAULT 'new',
      note TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX IF NOT EXISTS idx_seen_state ON seen_items(state, last_seen DESC);
    CREATE INDEX IF NOT EXISTS idx_seen_sig ON seen_items(sig_id);

    CREATE TABLE IF NOT EXISTS rule_stats (
      sig_id TEXT PRIMARY KEY,
      sig_key TEXT NOT NULL,
      sample_title TEXT NOT NULL,
      entity_shape TEXT NOT NULL,
      tactics_json TEXT NOT NULL,
      seen_count INTEGER NOT NULL DEFAULT 0,
      learned_count INTEGER NOT NULL DEFAULT 0,
      skipped_count INTEGER NOT NULL DEFAULT 0,
      affinity REAL NOT NULL DEFAULT 0,
      last_seen INTEGER NOT NULL DEFAULT 0,
      last_learned INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS token_df (
      token TEXT PRIMARY KEY,
      df INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS skill_matrix (
      topic TEXT PRIMARY KEY,
      level TEXT NOT NULL DEFAULT 'unseen',
      gap_score REAL NOT NULL DEFAULT 1.0,
      practiced_count INTEGER NOT NULL DEFAULT 0,
      last_practiced INTEGER NOT NULL DEFAULT 0,
      updated_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS hunt_cursors (
      cursor_key TEXT PRIMARY KEY,
      source TEXT NOT NULL,
      tenant TEXT NOT NULL,
      last_ts INTEGER NOT NULL DEFAULT 0,
      last_run INTEGER NOT NULL DEFAULT 0,
      items_seen INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS local_case_files (
      rel_path TEXT PRIMARY KEY,
      size INTEGER NOT NULL,
      mtime_ms INTEGER NOT NULL,
      sig_id TEXT NOT NULL,
      synced_at INTEGER NOT NULL
    );
  `);
  return {db, path: resolvedPath};
}

function jaccard(a, b) {
  if (!a.length && !b.length) return 0;
  const setA = new Set(a);
  const setB = new Set(b);
  let inter = 0;
  for (const item of setA) if (setB.has(item)) inter++;
  return inter / (setA.size + setB.size - inter);
}

function candidateSimilarity(a, b) {
  if (a.sig_id === b.sig_id) return 1;
  const sigSim = jaccard(a.tokens, b.tokens);
  const tacticSim = jaccard(a.tactics, b.tactics);
  const shapeMatch = a.entity_shape === b.entity_shape ? 1 : 0;
  const sourceMatch = a.source === b.source ? 0.1 : 0;
  return Math.min(1, 0.55 * sigSim + 0.25 * tacticSim + 0.15 * shapeMatch + sourceMatch);
}

function buildCompactCard(row, breakdown) {
  const card = {
    key: row.item_key,
    src: row.source,
    ten: row.tenant,
    id: row.item_id,
    title: row.title,
    sev: row.severity,
    shape: row.entity_shape,
    tactics: row.tactics,
    alerts: row.alert_count,
    raw: Boolean(row.has_raw_ref),
    ts: row.event_ts ? new Date(row.event_ts).toISOString() : null,
    score: Number(breakdown.total.toFixed(3)),
    why: breakdown.reasons,
  };
  if (row.verdict) card.verdict = row.verdict;
  if (row.status) card.status = row.status;
  return card;
}

function scoreCandidate(row, ctx, now) {
  const stat = ctx.stats.get(row.sig_id);
  const totalDocs = Math.max(1, ctx.totalDocs);

  // 1. TF-IDF rarity across tokens in local history (catches unusual/novel rules with zero keywords)
  let idfSum = 0;
  for (const tok of row.tokens) {
    const df = ctx.tokenDf.get(tok) ?? 0;
    idfSum += Math.log(1 + totalDocs / (1 + df));
  }
  const avgIdf = row.tokens.length ? idfSum / row.tokens.length : 1;
  const maxIdf = Math.log(1 + totalDocs);
  const tokenRarity = maxIdf > 0 ? Math.min(1, avgIdf / maxIdf) : 1;

  // 2. Signature rarity & novelty penalty for repeated/already-learned rules
  const seenCount = stat?.seen_count ?? 1;
  const sigNovelty = 1 / Math.sqrt(seenCount);
  const learnedPenalty = (stat?.learned_count ?? 0) > 0 ? 0.55 : 0;
  const skippedPenalty = (stat?.skipped_count ?? 0) > 0 ? Math.min(0.8, 0.35 * stat.skipped_count) : 0;
  const affinity = Math.max(-1, Math.min(1.5, stat?.affinity ?? 0));

  // 3. Evidence richness (prefer verifiable cases with raw refs/alerts/cmd/hash)
  let richness = 0;
  if (row.has_raw_ref) richness += 0.45;
  if (row.has_description) richness += 0.2;
  if (row.has_cmd_or_hash) richness += 0.25;
  if (row.alert_count >= 2 && row.alert_count <= 30) richness += 0.2;
  else if (row.alert_count > 30) richness += 0.1;

  // 4. Outcome ambiguity / learning intrigue (e.g. High sev FP, Indeterminate, multi-tactic)
  let ambiguity = 0;
  const v = row.verdict.toLowerCase();
  if (/indeterminate|chưa đủ|unknown/.test(v)) ambiguity += 0.4;
  else if (/false positive|\bfp\b/.test(v) && row.severity >= 3) ambiguity += 0.45;
  else if (/true positive|\btp\b/.test(v)) ambiguity += 0.35;
  if (row.tactics.length >= 2) ambiguity += 0.2;

  // 5. Skill gap (prioritize topics unseen or stale)
  let skillGap = 0;
  if (row.tactics.length) {
    let best = 0;
    for (const topic of row.tactics) {
      const s = ctx.skills.get(topic);
      if (!s) {
        best = Math.max(best, 0.7);
      } else {
        const days = s.last_practiced ? (now - s.last_practiced) / DAY_MS : 30;
        const staleBoost = Math.min(0.5, days / 30 * 0.5);
        best = Math.max(best, Math.min(1.2, s.gap_score + staleBoost));
      }
    }
    skillGap = best;
  }

  // 6. Noise penalty
  let noise = 0;
  if (row.is_noise) noise += 1.6;
  if (!row.has_raw_ref && !row.has_description && !row.has_cmd_or_hash) noise += 0.4;
  if (seenCount >= 20) noise += 0.5;

  const total =
    1.2 * (0.55 * tokenRarity + 0.45 * sigNovelty) +
    0.9 * richness +
    0.7 * ambiguity +
    0.65 * skillGap +
    0.6 * affinity -
    learnedPenalty -
    skippedPenalty -
    noise;

  const reasons = [];
  if (seenCount <= 2) reasons.push('rare');
  if (tokenRarity >= 0.75) reasons.push('novel');
  if (row.has_raw_ref) reasons.push('raw');
  if (row.has_cmd_or_hash) reasons.push('cmd/hash');
  if (ambiguity >= 0.35) reasons.push('debate');
  if (skillGap >= 0.7) reasons.push('gap');
  if (stat?.learned_count > 0) reasons.push('seen-in-case-mau');
  if (row.is_noise) reasons.push('noise');

  return {total, reasons};
}

function mmrSelect(candidates, topK, lambda) {
  const chosen = [];
  const pool = [...candidates];
  while (chosen.length < topK && pool.length) {
    let bestIdx = 0;
    let bestScore = -Infinity;
    for (let i = 0; i < pool.length; i++) {
      const c = pool[i];
      let maxSim = 0;
      for (const s of chosen) {
        const sim = candidateSimilarity(c.row, s.row);
        if (sim > maxSim) maxSim = sim;
      }
      const mmr = lambda * c.score - (1 - lambda) * maxSim;
      if (mmr > bestScore) {
        bestScore = mmr;
        bestIdx = i;
      }
    }
    chosen.push(pool.splice(bestIdx, 1)[0]);
  }
  return chosen;
}

function upsertRuleStat(db, {sig_id, sig_key, sample_title, entity_shape, tactics, now, seenDelta = 0, learnedDelta = 0, skippedDelta = 0, affinityDelta = 0, touchLearned = false}) {
  const existing = db.prepare('SELECT * FROM rule_stats WHERE sig_id = ?').get(sig_id);
  if (!existing) {
    db.prepare(`
      INSERT INTO rule_stats (sig_id, sig_key, sample_title, entity_shape, tactics_json, seen_count, learned_count, skipped_count, affinity, last_seen, last_learned)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      sig_id, sig_key, compactText(sample_title, 180), entity_shape, JSON.stringify(tactics),
      Math.max(0, seenDelta), Math.max(0, learnedDelta), Math.max(0, skippedDelta),
      affinityDelta, now, touchLearned ? now : 0
    );
    return;
  }
  db.prepare(`
    UPDATE rule_stats
    SET seen_count = seen_count + ?,
        learned_count = learned_count + ?,
        skipped_count = skipped_count + ?,
        affinity = MAX(-1.5, MIN(2.0, affinity + ?)),
        last_seen = MAX(last_seen, ?),
        last_learned = CASE WHEN ? THEN MAX(last_learned, ?) ELSE last_learned END
    WHERE sig_id = ?
  `).run(seenDelta, learnedDelta, skippedDelta, affinityDelta, now, touchLearned ? 1 : 0, now, sig_id);
}

function bumpTokenDf(db, tokens) {
  const stmt = db.prepare('INSERT INTO token_df (token, df) VALUES (?, 1) ON CONFLICT(token) DO UPDATE SET df = df + 1');
  for (const tok of tokens) stmt.run(tok);
}

function parseItem(item) {
  const source = String(item.source || '').trim().toLowerCase();
  const tenant = String(item.tenant || 'default').trim().toLowerCase();
  const itemId = String(item.id ?? '').trim();
  const title = compactText(item.title, 220);
  if (!source || !itemId || !title) throw Error('HUNT_ITEM_REQUIRED_FIELDS');
  const tags = [...new Set((Array.isArray(item.tags) ? item.tags : []).map(t => String(t).trim().toLowerCase()).filter(Boolean))];
  const rawBlob = `${title} ${item.hint ?? ''} ${tags.join(' ')}`;
  const sig = ruleSignature(title, rawBlob);
  const tactics = [...new Set([
    ...(Array.isArray(item.tactics) ? item.tactics.map(t => String(t).trim().toLowerCase()).filter(Boolean) : []),
    ...inferTactics(rawBlob),
  ])];
  const severity = normalizeSeverity(item.severity);
  const status = String(item.status ?? '').trim().toLowerCase();
  const verdict = String(item.verdict ?? '').trim();
  const alertCount = Number.isFinite(Number(item.alertCount)) ? Math.max(1, Math.floor(Number(item.alertCount))) : 1;
  const hasRawRef = item.hasRawRef ? 1 : 0;
  const hasDescription = item.hasDescription ? 1 : 0;
  const hasCmdOrHash = item.hasCmdOrHash || /\b(?:cmd\.exe|powershell|sha256|md5|commandline|http:\/\/|https:\/\/)\b/i.test(rawBlob) ? 1 : 0;
  const isNoise = tags.includes('noibo') || Boolean(item.isNoise) ? 1 : 0;
  const eventTs = parseTimestamp(item.timestamp);
  return {
    item_key: `${source}:${tenant}:${itemId}`,
    source, tenant, item_id: itemId, title,
    sig_id: sig.id, sig_key: sig.key, entity_shape: sig.entityShape,
    tokens: tokenize(title),
    tactics, tags, severity, status, verdict,
    alert_count: alertCount, has_raw_ref: hasRawRef,
    has_description: hasDescription, has_cmd_or_hash: hasCmdOrHash,
    is_noise: isNoise, event_ts: eventTs,
  };
}

function ingestItems(db, args) {
  const now = Date.now();
  const items = Array.isArray(args.items) ? args.items : [];
  if (items.length > 500) throw Error('HUNT_INGEST_BATCH_TOO_LARGE');
  let inserted = 0;
  let updated = 0;
  let skippedNoise = 0;
  const maxTsByCursor = new Map();

  db.exec('BEGIN IMMEDIATE');
  try {
    const findStmt = db.prepare('SELECT item_key, state, verdict, has_raw_ref, has_description, has_cmd_or_hash, alert_count, severity, status FROM seen_items WHERE item_key = ?');
    const insertStmt = db.prepare(`
      INSERT INTO seen_items (
        item_key, source, tenant, item_id, title, sig_id, sig_key, entity_shape,
        tactics_json, tags_json, severity, status, verdict, alert_count,
        has_raw_ref, has_description, has_cmd_or_hash, is_noise, event_ts,
        first_seen, last_seen, last_shown, state, note
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'new', '')
    `);
    const updateStmt = db.prepare(`
      UPDATE seen_items
      SET title = ?, tactics_json = ?, tags_json = ?, severity = ?, status = ?,
          verdict = CASE WHEN ? != '' THEN ? ELSE verdict END,
          alert_count = MAX(alert_count, ?),
          has_raw_ref = MAX(has_raw_ref, ?),
          has_description = MAX(has_description, ?),
          has_cmd_or_hash = MAX(has_cmd_or_hash, ?),
          is_noise = ?,
          event_ts = MAX(event_ts, ?),
          last_seen = ?
      WHERE item_key = ?
    `);
    const cursorStmt = db.prepare(`
      INSERT INTO hunt_cursors (cursor_key, source, tenant, last_ts, last_run, items_seen)
      VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(cursor_key) DO UPDATE SET
        last_ts = MAX(last_ts, excluded.last_ts),
        last_run = excluded.last_run,
        items_seen = items_seen + excluded.items_seen
    `);

    for (const raw of items) {
      const p = parseItem(raw);
      if (p.is_noise) skippedNoise++;
      const cKey = `${p.source}:${p.tenant}`;
      const prevCursor = maxTsByCursor.get(cKey) ?? {source: p.source, tenant: p.tenant, ts: 0, count: 0};
      prevCursor.ts = Math.max(prevCursor.ts, p.event_ts);
      prevCursor.count += 1;
      maxTsByCursor.set(cKey, prevCursor);

      const exists = findStmt.get(p.item_key);
      if (!exists) {
        insertStmt.run(
          p.item_key, p.source, p.tenant, p.item_id, p.title, p.sig_id, p.sig_key, p.entity_shape,
          JSON.stringify(p.tactics), JSON.stringify(p.tags), p.severity, p.status, p.verdict, p.alert_count,
          p.has_raw_ref, p.has_description, p.has_cmd_or_hash, p.is_noise, p.event_ts,
          now, now
        );
        bumpTokenDf(db, p.tokens);
        upsertRuleStat(db, {sig_id: p.sig_id, sig_key: p.sig_key, sample_title: p.title, entity_shape: p.entity_shape, tactics: p.tactics, now, seenDelta: 1});
        inserted++;
      } else {
        updateStmt.run(
          p.title, JSON.stringify(p.tactics), JSON.stringify(p.tags), p.severity, p.status,
          p.verdict, p.verdict, p.alert_count, p.has_raw_ref, p.has_description, p.has_cmd_or_hash,
          p.is_noise, p.event_ts, now, p.item_key
        );
        updated++;
      }
    }

    if (args.advanceCursor !== false) {
      for (const [cKey, cur] of maxTsByCursor) {
        cursorStmt.run(cKey, cur.source, cur.tenant, cur.ts, now, cur.count);
      }
    }
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  return {inserted, updated, skippedNoise, totalInput: items.length};
}

function selectDigest(db, args) {
  const now = Date.now();
  const topK = Math.max(1, Math.min(30, Math.floor(args.topK ?? 15)));
  const lambda = Math.max(0.2, Math.min(1, Number(args.lambda ?? 0.72)));
  const cooldownMs = Math.max(0, Number(args.cooldownHours ?? 24) * 3600 * 1000);
  const sources = Array.isArray(args.sources) && args.sources.length ? args.sources.map(s => String(s).toLowerCase()) : null;
  const tenant = args.tenant ? String(args.tenant).toLowerCase() : null;
  const includeNoise = Boolean(args.includeNoise);
  const includeShown = Boolean(args.includeShown);
  const markShown = args.markShown !== false;
  const maxPool = Math.max(topK * 4, 200);

  const where = ["state NOT IN ('learned','skipped')"];
  const params = [];
  if (!includeNoise) where.push('is_noise = 0');
  if (!includeShown && cooldownMs > 0) {
    where.push('(last_shown = 0 OR last_shown < ?)');
    params.push(now - cooldownMs);
  }
  if (sources) {
    where.push(`source IN (${sources.map(() => '?').join(',')})`);
    params.push(...sources);
  }
  if (tenant) {
    where.push('tenant = ?');
    params.push(tenant);
  }

  const rowsRaw = db.prepare(`
    SELECT * FROM seen_items
    WHERE ${where.join(' AND ')}
    ORDER BY last_seen DESC
    LIMIT ?
  `).all(...params, maxPool);

  const stats = new Map(db.prepare('SELECT * FROM rule_stats').all().map(r => [r.sig_id, r]));
  const tokenDf = new Map(db.prepare('SELECT token, df FROM token_df').all().map(r => [r.token, r.df]));
  const skills = new Map(db.prepare('SELECT * FROM skill_matrix').all().map(r => [r.topic, r]));
  const totalDocs = db.prepare('SELECT COUNT(*) AS n FROM seen_items').get().n;
  const ctx = {stats, tokenDf, skills, totalDocs};

  // Pre-dedup by signature: keep highest-scoring representative per rule signature
  const bestBySig = new Map();
  for (const r of rowsRaw) {
    const row = {
      ...r,
      tactics: JSON.parse(r.tactics_json),
      tags: JSON.parse(r.tags_json),
      tokens: tokenize(r.title),
    };
    const breakdown = scoreCandidate(row, ctx, now);
    const prev = bestBySig.get(row.sig_id);
    if (!prev || breakdown.total > prev.score) {
      bestBySig.set(row.sig_id, {row, score: breakdown.total, breakdown});
    }
  }

  const deduped = [...bestBySig.values()].sort((a, b) => b.score - a.score);
  const picked = mmrSelect(deduped, topK, lambda);

  if (markShown && picked.length) {
    const markStmt = db.prepare("UPDATE seen_items SET last_shown = ?, state = CASE WHEN state = 'new' THEN 'shown' ELSE state END WHERE item_key = ?");
    db.exec('BEGIN IMMEDIATE');
    try {
      for (const p of picked) markStmt.run(now, p.row.item_key);
      db.exec('COMMIT');
    } catch (e) {
      db.exec('ROLLBACK');
      throw e;
    }
  }

  return {
    poolScanned: rowsRaw.length,
    uniqueSignatures: deduped.length,
    returned: picked.length,
    topK,
    lambda,
    cooldownHours: cooldownMs / 3600000,
    digest: picked.map(p => buildCompactCard(p.row, p.breakdown)),
  };
}

function recordFeedback(db, args) {
  const now = Date.now();
  const action = args.feedback;
  if (!['learned', 'skipped', 'more_like_this', 'weak_topic'].includes(action)) {
    throw Error('HUNT_FEEDBACK_INVALID');
  }
  const note = compactText(args.note ?? '', 500);

  if (action === 'weak_topic') {
    const topic = String(args.topic ?? '').trim().toLowerCase();
    if (!topic) throw Error('HUNT_TOPIC_REQUIRED');
    db.prepare(`
      INSERT INTO skill_matrix (topic, level, gap_score, practiced_count, last_practiced, updated_at)
      VALUES (?, 'weak', 1.15, 0, 0, ?)
      ON CONFLICT(topic) DO UPDATE SET level = 'weak', gap_score = 1.15, updated_at = excluded.updated_at
    `).run(topic, now);
    return {topic, level: 'weak', gapScore: 1.15};
  }

  const itemKey = args.itemKey || (args.source && args.id ? `${String(args.source).toLowerCase()}:${String(args.tenant || 'default').toLowerCase()}:${String(args.id)}` : null);
  if (!itemKey) throw Error('HUNT_ITEM_KEY_REQUIRED');
  const row = db.prepare('SELECT * FROM seen_items WHERE item_key = ?').get(itemKey);
  if (!row) throw Error('HUNT_ITEM_NOT_FOUND');
  const tactics = JSON.parse(row.tactics_json);

  db.exec('BEGIN IMMEDIATE');
  try {
    if (action === 'learned') {
      db.prepare("UPDATE seen_items SET state = 'learned', note = CASE WHEN ? != '' THEN ? ELSE note END WHERE item_key = ?").run(note, note, itemKey);
      upsertRuleStat(db, {sig_id: row.sig_id, sig_key: row.sig_key, sample_title: row.title, entity_shape: row.entity_shape, tactics, now, learnedDelta: 1, affinityDelta: -0.2, touchLearned: true});
      for (const topic of tactics) {
        db.prepare(`
          INSERT INTO skill_matrix (topic, level, gap_score, practiced_count, last_practiced, updated_at)
          VALUES (?, 'practiced', 0.35, 1, ?, ?)
          ON CONFLICT(topic) DO UPDATE SET
            level = 'practiced',
            gap_score = MAX(0.1, gap_score - 0.25),
            practiced_count = practiced_count + 1,
            last_practiced = excluded.last_practiced,
            updated_at = excluded.updated_at
        `).run(topic, now, now);
      }
    } else if (action === 'skipped') {
      const applyToCluster = args.applyToCluster !== false;
      if (applyToCluster) {
        db.prepare("UPDATE seen_items SET state = 'skipped', note = CASE WHEN ? != '' THEN ? ELSE note END WHERE sig_id = ? AND state IN ('new','shown')").run(note, note, row.sig_id);
      } else {
        db.prepare("UPDATE seen_items SET state = 'skipped', note = CASE WHEN ? != '' THEN ? ELSE note END WHERE item_key = ?").run(note, note, itemKey);
      }
      upsertRuleStat(db, {sig_id: row.sig_id, sig_key: row.sig_key, sample_title: row.title, entity_shape: row.entity_shape, tactics, now, skippedDelta: 1, affinityDelta: -0.35});
    } else if (action === 'more_like_this') {
      db.prepare("UPDATE seen_items SET note = CASE WHEN ? != '' THEN ? ELSE note END WHERE item_key = ?").run(note, note, itemKey);
      upsertRuleStat(db, {sig_id: row.sig_id, sig_key: row.sig_key, sample_title: row.title, entity_shape: row.entity_shape, tactics, now, affinityDelta: 0.65});
      for (const topic of tactics) {
        db.prepare(`
          INSERT INTO skill_matrix (topic, level, gap_score, practiced_count, last_practiced, updated_at)
          VALUES (?, 'interested', 1.0, 0, 0, ?)
          ON CONFLICT(topic) DO UPDATE SET gap_score = MIN(1.3, gap_score + 0.25), updated_at = excluded.updated_at
        `).run(topic, now);
      }
    }
    db.exec('COMMIT');
  } catch (e) {
    db.exec('ROLLBACK');
    throw e;
  }

  return {itemKey, feedback: action, sigId: row.sig_id, tactics};
}

async function syncLocalCases(db, root = DEFAULT_CASE_ROOT) {
  const now = Date.now();
  const base = await realpath(root);
  const files = [];
  async function walk(dir) {
    const entries = await readdir(dir, {withFileTypes: true});
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const full = resolve(dir, entry.name);
      if (entry.isDirectory()) await walk(full);
      else if (entry.isFile() && SUPPORTED_EXT.has(extname(entry.name).toLowerCase())) {
        files.push(full);
      }
    }
  }
  await walk(base);

  const known = new Map(db.prepare('SELECT rel_path, size, mtime_ms FROM local_case_files').all().map(r => [r.rel_path, r]));
  let synced = 0;
  let unchanged = 0;

  db.exec('BEGIN IMMEDIATE');
  try {
    const upsertFile = db.prepare('INSERT OR REPLACE INTO local_case_files (rel_path, size, mtime_ms, sig_id, synced_at) VALUES (?, ?, ?, ?, ?)');
    for (const full of files) {
      const rel = relative(base, full).split(sep).join('/');
      const st = await lstat(full);
      const prev = known.get(rel);
      if (prev && prev.size === st.size && prev.mtime_ms === Math.floor(st.mtimeMs)) {
        unchanged++;
        continue;
      }
      // Read only first 1024 bytes to stay fast and cheap
      let snippet = '';
      if (st.size > 0 && st.size <= 2_000_000) {
        const buf = await readFile(full);
        const enc = buf[0] === 255 && buf[1] === 254 ? 'utf-16le' : buf[0] === 254 && buf[1] === 255 ? 'utf-16be' : 'utf-8';
        snippet = new TextDecoder(enc, {fatal: false}).decode(buf.subarray(0, 1024)).split(/\r?\n/).slice(0, 5).join(' ');
      }
      const label = rel.replace(/^[^/]+\//, '').replace(/\.[^.]+$/, '');
      const title = `${label} ${snippet}`.trim();
      const sig = ruleSignature(label.length >= 6 ? label : title, snippet);
      const tactics = inferTactics(title);
      upsertFile.run(rel, st.size, Math.floor(st.mtimeMs), sig.id, now);
      upsertRuleStat(db, {
        sig_id: sig.id, sig_key: sig.key, sample_title: compactText(label, 160),
        entity_shape: sig.entityShape, tactics, now, learnedDelta: 1, touchLearned: true
      });
      synced++;
    }
    db.exec('COMMIT');
  } catch (e) {
    db.exec('ROLLBACK');
    throw e;
  }

  return {source: 'Case_mau', totalFiles: files.length, synced, unchanged};
}

function getCursors(db, args) {
  const rows = args.source
    ? db.prepare('SELECT * FROM hunt_cursors WHERE source = ? ORDER BY last_run DESC').all(String(args.source).toLowerCase())
    : db.prepare('SELECT * FROM hunt_cursors ORDER BY last_run DESC').all();
  return {
    cursors: rows.map(r => ({
      source: r.source,
      tenant: r.tenant,
      lastTs: r.last_ts ? new Date(r.last_ts).toISOString() : null,
      lastRun: r.last_run ? new Date(r.last_run).toISOString() : null,
      itemsSeen: r.items_seen,
    })),
  };
}

function getStats(db) {
  const states = db.prepare('SELECT state, COUNT(*) AS n FROM seen_items GROUP BY state').all();
  const sources = db.prepare('SELECT source, COUNT(*) AS n FROM seen_items GROUP BY source').all();
  const ruleCount = db.prepare('SELECT COUNT(*) AS n FROM rule_stats').get().n;
  const learnedRules = db.prepare('SELECT COUNT(*) AS n FROM rule_stats WHERE learned_count > 0').get().n;
  const localCases = db.prepare('SELECT COUNT(*) AS n FROM local_case_files').get().n;
  const skills = db.prepare('SELECT topic, level, gap_score, practiced_count, last_practiced FROM skill_matrix ORDER BY gap_score DESC LIMIT 12').all();
  return {
    byState: Object.fromEntries(states.map(r => [r.state, r.n])),
    bySource: Object.fromEntries(sources.map(r => [r.source, r.n])),
    uniqueRules: ruleCount,
    learnedRules,
    localCaseFiles: localCases,
    skills: skills.map(s => ({
      topic: s.topic,
      level: s.level,
      gap: Number(s.gap_score.toFixed(2)),
      practiced: s.practiced_count,
    })),
    cooldownDefaultHours: COOLDOWN_MS / 3600000,
  };
}

export async function hunt(args, {dbPath, caseRoot} = {}) {
  const {db} = openDb(dbPath);
  try {
    switch (args.operation) {
      case 'sync_local':
        return await syncLocalCases(db, caseRoot ?? DEFAULT_CASE_ROOT);
      case 'ingest':
        return ingestItems(db, args);
      case 'select':
        return selectDigest(db, args);
      case 'feedback':
        return recordFeedback(db, args);
      case 'cursor':
        return getCursors(db, args);
      case 'stats':
        return getStats(db);
      default:
        throw Error('HUNT_OPERATION_UNSUPPORTED');
    }
  } finally {
    db.close();
  }
}
