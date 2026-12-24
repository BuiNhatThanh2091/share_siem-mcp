// Persistent per-provider rate-limit, quota tracking, cooldown (circuit-breaker),
// and static threat-feed storage backed by the existing ti-cache.sqlite database.

const MINUTE_MS = 60 * 1000;
const HOUR_MS = 60 * MINUTE_MS;
const DAY_MS = 24 * HOUR_MS;
const WEEK_MS = 7 * DAY_MS;

export const DEFAULT_TTLS = Object.freeze({
  ip_reputation: 24 * HOUR_MS,
  ip_enrichment: 7 * DAY_MS,
  dns: 1 * HOUR_MS,
  rdap: 7 * DAY_MS,
  crtsh: 7 * DAY_MS,
  hash: 7 * DAY_MS,
  url: 12 * HOUR_MS,
  cve: 24 * HOUR_MS,
  email: 7 * DAY_MS,
  cidr: 12 * HOUR_MS,
  feed_kev: 24 * HOUR_MS,
  feed_feodo: 6 * HOUR_MS,
  feed_openphish: 12 * HOUR_MS,
  feed_blocklist_de: 2 * HOUR_MS,
  feed_tor_exits: 6 * HOUR_MS,
  rdap_bootstrap: 30 * DAY_MS
});

// Conservative budgets set strictly BELOW real vendor hard caps to avoid 429/IP bans.
export const RATE_POLICIES = Object.freeze({
  abuseipdb: {
    minIntervalMs: 350,
    perMinute: 60,
    perDay: 900, // real free cap: 1000/day
    defaultCooldownMs: 15 * MINUTE_MS,
    authCooldownMs: 6 * HOUR_MS,
    maxWaitMs: 2500
  },
  abuseipdb_block: {
    minIntervalMs: 600,
    perMinute: 20,
    perDay: 90, // real free cap: 100/day
    defaultCooldownMs: 30 * MINUTE_MS,
    authCooldownMs: 6 * HOUR_MS,
    maxWaitMs: 2500
  },
  virustotal: {
    minIntervalMs: 16000, // real free cap: 4 req/min -> 16s spacing (~3.75/min)
    perMinute: 4,
    perDay: 450, // real free cap: 500/day
    defaultCooldownMs: 15 * MINUTE_MS,
    authCooldownMs: 6 * HOUR_MS,
    maxWaitMs: 17000
  },
  greynoise: {
    minIntervalMs: 1000,
    perMinute: 15,
    perWeek: 45, // real Community cap: 50/week shared between web UI + API
    defaultCooldownMs: 60 * MINUTE_MS,
    authCooldownMs: 6 * HOUR_MS,
    maxWaitMs: 2000
  },
  otx: {
    minIntervalMs: 250,
    perMinute: 60,
    perHour: 2000,
    defaultCooldownMs: 10 * MINUTE_MS,
    authCooldownMs: 6 * HOUR_MS,
    maxWaitMs: 2000
  },
  ipinfo: {
    minIntervalMs: 150,
    perMinute: 120,
    defaultCooldownMs: 15 * MINUTE_MS,
    authCooldownMs: 6 * HOUR_MS,
    maxWaitMs: 1500
  },
  cleantalk: {
    minIntervalMs: 500,
    perMinute: 40,
    perDay: 900,
    defaultCooldownMs: 15 * MINUTE_MS,
    authCooldownMs: 6 * HOUR_MS,
    maxWaitMs: 2000
  },
  internetdb: {
    minIntervalMs: 150,
    perMinute: 120,
    defaultCooldownMs: 5 * MINUTE_MS,
    authCooldownMs: 30 * MINUTE_MS,
    maxWaitMs: 1500
  },
  stopforumspam: {
    minIntervalMs: 350,
    perMinute: 60,
    defaultCooldownMs: 10 * MINUTE_MS,
    authCooldownMs: 30 * MINUTE_MS,
    maxWaitMs: 1500
  },
  ripestat: {
    minIntervalMs: 300,
    perMinute: 60,
    defaultCooldownMs: 10 * MINUTE_MS,
    authCooldownMs: 30 * MINUTE_MS,
    maxWaitMs: 1500
  },
  doh: {
    minIntervalMs: 50,
    perMinute: 180,
    defaultCooldownMs: 2 * MINUTE_MS,
    authCooldownMs: 10 * MINUTE_MS,
    maxWaitMs: 1000
  },
  rdap: {
    minIntervalMs: 450,
    perMinute: 35,
    defaultCooldownMs: 10 * MINUTE_MS,
    authCooldownMs: 30 * MINUTE_MS,
    maxWaitMs: 2000
  },
  crtsh: {
    minIntervalMs: 1500,
    perMinute: 12,
    defaultCooldownMs: 15 * MINUTE_MS,
    authCooldownMs: 30 * MINUTE_MS,
    maxWaitMs: 3000
  },
  hashlookup: {
    minIntervalMs: 250,
    perMinute: 90,
    defaultCooldownMs: 10 * MINUTE_MS,
    authCooldownMs: 30 * MINUTE_MS,
    maxWaitMs: 1500
  },
  malwarebazaar: {
    minIntervalMs: 600,
    perMinute: 30,
    perDay: 1000,
    defaultCooldownMs: 15 * MINUTE_MS,
    authCooldownMs: 6 * HOUR_MS,
    maxWaitMs: 2500
  },
  threatfox: {
    minIntervalMs: 600,
    perMinute: 30,
    perDay: 1000,
    defaultCooldownMs: 15 * MINUTE_MS,
    authCooldownMs: 6 * HOUR_MS,
    maxWaitMs: 2500
  },
  urlhaus: {
    minIntervalMs: 600,
    perMinute: 30,
    perDay: 1000,
    defaultCooldownMs: 15 * MINUTE_MS,
    authCooldownMs: 6 * HOUR_MS,
    maxWaitMs: 2500
  },
  urlscan: {
    minIntervalMs: 600,
    perMinute: 30,
    perDay: 1000,
    defaultCooldownMs: 15 * MINUTE_MS,
    authCooldownMs: 6 * HOUR_MS,
    maxWaitMs: 2500
  },
  epss: {
    minIntervalMs: 150,
    perMinute: 120,
    defaultCooldownMs: 5 * MINUTE_MS,
    authCooldownMs: 30 * MINUTE_MS,
    maxWaitMs: 1500
  },
  nvd: {
    minIntervalMs: 650, // overridden dynamically to 6500ms if no NVD_API_KEY
    perMinute: 40,
    defaultCooldownMs: 10 * MINUTE_MS,
    authCooldownMs: 6 * HOUR_MS,
    maxWaitMs: 7000
  },
  xposedornot: {
    minIntervalMs: 1000,
    perMinute: 30,
    defaultCooldownMs: 15 * MINUTE_MS,
    authCooldownMs: 60 * MINUTE_MS,
    maxWaitMs: 2500
  },
  ipwhois: {
    minIntervalMs: 250,
    perMinute: 60,
    perDay: 900, // free keyless cap: ~1000/day
    defaultCooldownMs: 15 * MINUTE_MS,
    authCooldownMs: 60 * MINUTE_MS,
    maxWaitMs: 1500
  },
  ipapi_com: {
    minIntervalMs: 4200, // free keyless cap: 15 req/min -> ~14/min safe
    perMinute: 14,
    defaultCooldownMs: 60 * MINUTE_MS,
    authCooldownMs: 60 * MINUTE_MS,
    maxWaitMs: 4500
  },
  proxycheck: {
    minIntervalMs: 1000,
    perMinute: 20,
    perDay: 90, // free anonymous cap: 100/day
    defaultCooldownMs: 60 * MINUTE_MS,
    authCooldownMs: 60 * MINUTE_MS,
    maxWaitMs: 2000
  },
  cymru_mhr: {
    minIntervalMs: 500,
    perMinute: 30,
    defaultCooldownMs: 15 * MINUTE_MS,
    authCooldownMs: 30 * MINUTE_MS,
    maxWaitMs: 2000
  }
});

export function ensureLimiterSchema(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS ti_rate_events (
      provider TEXT NOT NULL,
      ts INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_ti_rate_provider_ts ON ti_rate_events (provider, ts);

    CREATE TABLE IF NOT EXISTS ti_provider_state (
      provider TEXT PRIMARY KEY,
      cooldown_until INTEGER NOT NULL DEFAULT 0,
      last_status INTEGER,
      last_error_code TEXT,
      last_message TEXT,
      updated_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS ti_feeds (
      feed_id TEXT PRIMARY KEY,
      fetched_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      entry_count INTEGER NOT NULL DEFAULT 0,
      meta_json TEXT
    );

    CREATE TABLE IF NOT EXISTS ti_feed_items (
      feed_id TEXT NOT NULL,
      item_key TEXT NOT NULL,
      value_json TEXT NOT NULL,
      PRIMARY KEY (feed_id, item_key)
    );
    CREATE INDEX IF NOT EXISTS idx_ti_feed_items_feed ON ti_feed_items (feed_id);
  `);
}

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

export function parseRetryAfterMs(headers, fallbackMs = 15 * MINUTE_MS, now = Date.now()) {
  if (!headers || typeof headers.get !== 'function') return fallbackMs;
  const retryAfter = headers.get('retry-after') ?? headers.get('Retry-After');
  if (retryAfter) {
    const trimmed = String(retryAfter).trim();
    if (/^\d+$/.test(trimmed)) {
      const sec = Number(trimmed);
      if (sec > 0) return Math.min(24 * HOUR_MS, sec * 1000);
    } else {
      const dateMs = Date.parse(trimmed);
      if (Number.isFinite(dateMs) && dateMs > now) {
        return Math.min(24 * HOUR_MS, dateMs - now);
      }
    }
  }
  const resetRaw = headers.get('x-ratelimit-reset') ?? headers.get('X-RateLimit-Reset');
  if (resetRaw) {
    const num = Number(String(resetRaw).trim());
    if (Number.isFinite(num) && num > 0) {
      // Heuristic: unix timestamp in seconds vs delta seconds
      const targetMs = num > 1_000_000_000 ? num * 1000 : now + num * 1000;
      if (targetMs > now) {
        return Math.min(24 * HOUR_MS, Math.max(5000, targetMs - now));
      }
    }
  }
  return fallbackMs;
}

export function attachLimiterAndFeeds(db) {
  ensureLimiterSchema(db);

  const insertEventStmt = db.prepare('INSERT INTO ti_rate_events (provider, ts) VALUES (?, ?)');
  const pruneEventsStmt = db.prepare('DELETE FROM ti_rate_events WHERE ts < ?');
  const countSinceStmt = db.prepare('SELECT COUNT(*) AS cnt FROM ti_rate_events WHERE provider = ? AND ts >= ?');
  const oldestSinceStmt = db.prepare('SELECT MIN(ts) AS oldest FROM ti_rate_events WHERE provider = ? AND ts >= ?');
  const lastEventStmt = db.prepare('SELECT MAX(ts) AS last_ts FROM ti_rate_events WHERE provider = ?');
  const listEventProvidersStmt = db.prepare('SELECT DISTINCT provider FROM ti_rate_events');

  const getStateStmt = db.prepare('SELECT provider, cooldown_until, last_status, last_error_code, last_message, updated_at FROM ti_provider_state WHERE provider = ?');
  const listStateStmt = db.prepare('SELECT provider, cooldown_until, last_status, last_error_code, last_message, updated_at FROM ti_provider_state');
  const upsertStateStmt = db.prepare(`
    INSERT INTO ti_provider_state (provider, cooldown_until, last_status, last_error_code, last_message, updated_at)
    VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(provider) DO UPDATE SET
      cooldown_until = excluded.cooldown_until,
      last_status = excluded.last_status,
      last_error_code = excluded.last_error_code,
      last_message = excluded.last_message,
      updated_at = excluded.updated_at
  `);
  const deleteStateStmt = db.prepare('DELETE FROM ti_provider_state WHERE provider = ?');
  const deleteAllStatesStmt = db.prepare('DELETE FROM ti_provider_state');

  const getFeedMetaStmt = db.prepare('SELECT feed_id, fetched_at, expires_at, entry_count, meta_json FROM ti_feeds WHERE feed_id = ?');
  const listFeedsStmt = db.prepare('SELECT feed_id, fetched_at, expires_at, entry_count, meta_json FROM ti_feeds');
  const upsertFeedMetaStmt = db.prepare(`
    INSERT INTO ti_feeds (feed_id, fetched_at, expires_at, entry_count, meta_json)
    VALUES (?, ?, ?, ?, ?)
    ON CONFLICT(feed_id) DO UPDATE SET
      fetched_at = excluded.fetched_at,
      expires_at = excluded.expires_at,
      entry_count = excluded.entry_count,
      meta_json = excluded.meta_json
  `);
  const deleteFeedItemsStmt = db.prepare('DELETE FROM ti_feed_items WHERE feed_id = ?');
  const insertFeedItemStmt = db.prepare(`
    INSERT INTO ti_feed_items (feed_id, item_key, value_json)
    VALUES (?, ?, ?)
    ON CONFLICT(feed_id, item_key) DO UPDATE SET value_json = excluded.value_json
  `);
  const getFeedItemStmt = db.prepare('SELECT value_json FROM ti_feed_items WHERE feed_id = ? AND item_key = ?');

  // Serialize slot acquisition per provider in-process so concurrent workers cannot race past caps.
  const queues = new Map();

  function evaluateLimits(provider, policy, now) {
    const state = getStateStmt.get(provider);
    if (state && state.cooldown_until > now) {
      const retryAfterSec = Math.ceil((state.cooldown_until - now) / 1000);
      return {
        allowed: false,
        hardBlock: true,
        waitMs: state.cooldown_until - now,
        retryAfterSec,
        errorCode: state.last_error_code || 'TI_COOLDOWN_ACTIVE',
        message: `Nguồn ${provider} đang tạm nghỉ (cooldown ${retryAfterSec}s) do ${state.last_message || 'giới hạn trước đó'}.`
      };
    }

    // Hard multi-hour/day/week caps: NEVER sleep, fail fast with clear reset info.
    const hardWindows = [
      ['perWeek', WEEK_MS, 'tuần'],
      ['perDay', DAY_MS, 'ngày'],
      ['perHour', HOUR_MS, 'giờ']
    ];
    for (const [field, spanMs, label] of hardWindows) {
      const cap = policy[field];
      if (!cap) continue;
      const used = Number(countSinceStmt.get(provider, now - spanMs)?.cnt ?? 0);
      if (used >= cap) {
        const oldest = Number(oldestSinceStmt.get(provider, now - spanMs)?.oldest ?? now);
        const waitMs = Math.max(1000, oldest + spanMs - now);
        const retryAfterSec = Math.ceil(waitMs / 1000);
        return {
          allowed: false,
          hardBlock: true,
          waitMs,
          retryAfterSec,
          errorCode: 'TI_QUOTA_EXHAUSTED',
          message: `Đã chạm ngưỡng an toàn của ${provider} (${used}/${cap} req/${label}). Đợi ~${retryAfterSec}s hoặc dùng cache.`
        };
      }
    }

    // Short windows (perMinute & minIntervalMs): eligible for polite spacing if within maxWaitMs.
    let waitMs = 0;
    if (policy.perMinute) {
      const usedMin = Number(countSinceStmt.get(provider, now - MINUTE_MS)?.cnt ?? 0);
      if (usedMin >= policy.perMinute) {
        const oldest = Number(oldestSinceStmt.get(provider, now - MINUTE_MS)?.oldest ?? now);
        waitMs = Math.max(waitMs, oldest + MINUTE_MS - now + 50);
      }
    }
    if (policy.minIntervalMs) {
      const lastTs = Number(lastEventStmt.get(provider)?.last_ts ?? 0);
      if (lastTs > 0) {
        const gap = now - lastTs;
        if (gap < policy.minIntervalMs) {
          waitMs = Math.max(waitMs, policy.minIntervalMs - gap);
        }
      }
    }

    if (waitMs > 0) {
      return {
        allowed: false,
        hardBlock: false,
        waitMs,
        retryAfterSec: Math.ceil(waitMs / 1000),
        errorCode: 'TI_RATE_THROTTLED',
        message: `Đang giãn tốc độ ${provider} (cần chờ ${Math.ceil(waitMs / 1000)}s để không vượt giới hạn).`
      };
    }

    return { allowed: true, hardBlock: false, waitMs: 0, retryAfterSec: 0 };
  }

  async function acquireSlot(provider, { policyOverride = {}, waitForSlot = false, nowFn = Date.now, sleepFn = sleep } = {}) {
    const basePolicy = RATE_POLICIES[provider] || { minIntervalMs: 300, perMinute: 60, maxWaitMs: 2000, defaultCooldownMs: 10 * MINUTE_MS, authCooldownMs: 6 * HOUR_MS };
    const policy = { ...basePolicy, ...policyOverride };
    const maxWait = waitForSlot ? Math.max(policy.maxWaitMs ?? 2000, 17000) : (policy.maxWaitMs ?? 2000);

    const prev = queues.get(provider) || Promise.resolve();
    let release;
    const gate = new Promise(resolve => { release = resolve; });
    queues.set(provider, prev.then(() => gate, () => gate));

    await prev;
    try {
      const now = nowFn();
      // Keep rate events table small (retain 8 days for weekly caps like GreyNoise).
      pruneEventsStmt.run(now - 8 * DAY_MS);

      const check = evaluateLimits(provider, policy, now);
      if (check.allowed) {
        insertEventStmt.run(provider, now);
        return { allowed: true, waitedMs: 0 };
      }
      if (!check.hardBlock && check.waitMs <= maxWait) {
        await sleepFn(check.waitMs);
        const after = nowFn();
        const recheck = evaluateLimits(provider, policy, after);
        if (recheck.allowed) {
          insertEventStmt.run(provider, after);
          return { allowed: true, waitedMs: check.waitMs };
        }
        return {
          allowed: false,
          errorCode: recheck.errorCode,
          retryAfterSec: recheck.retryAfterSec,
          message: recheck.message
        };
      }
      return {
        allowed: false,
        errorCode: check.errorCode,
        retryAfterSec: check.retryAfterSec,
        message: check.message
      };
    } finally {
      release();
    }
  }

  function recordOutcome(provider, { status = 0, errorCode = null, message = '', headers = null, fatal = null, now = Date.now() } = {}) {
    const policy = RATE_POLICIES[provider] || { defaultCooldownMs: 10 * MINUTE_MS, authCooldownMs: 6 * HOUR_MS };
    if (fatal === 'RATE_LIMITED' || status === 429) {
      const cooldownMs = parseRetryAfterMs(headers, policy.defaultCooldownMs, now);
      upsertStateStmt.run(provider, now + cooldownMs, status || 429, errorCode || 'RATE_LIMITED', String(message || 'HTTP 429').slice(0, 200), now);
      return { cooldownUntil: new Date(now + cooldownMs).toISOString(), cooldownSec: Math.ceil(cooldownMs / 1000) };
    }
    if (fatal === 'AUTH_ERROR' || status === 401 || status === 403) {
      const cooldownMs = policy.authCooldownMs || 6 * HOUR_MS;
      upsertStateStmt.run(provider, now + cooldownMs, status || 401, errorCode || 'AUTH_ERROR', String(message || 'Auth failed').slice(0, 200), now);
      return { cooldownUntil: new Date(now + cooldownMs).toISOString(), cooldownSec: Math.ceil(cooldownMs / 1000) };
    }
    if (status >= 200 && status < 300) {
      // Clear expired/old error state on healthy response.
      deleteStateStmt.run(provider);
    }
    return null;
  }

  function clearCooldown(provider = null) {
    if (provider) {
      const info = deleteStateStmt.run(provider);
      return { cleared: Number(info.changes ?? 0), provider };
    }
    const info = deleteAllStatesStmt.run();
    return { cleared: Number(info.changes ?? 0), provider: 'all' };
  }

  function getQuotaSnapshot(now = Date.now()) {
    pruneEventsStmt.run(now - 8 * DAY_MS);
    const states = new Map(listStateStmt.all().map(r => [r.provider, r]));
    const activeProviders = new Set([
      ...Object.keys(RATE_POLICIES),
      ...listEventProvidersStmt.all().map(r => r.provider),
      ...states.keys()
    ]);

    const snapshot = {};
    for (const pid of activeProviders) {
      const policy = RATE_POLICIES[pid] || {};
      const state = states.get(pid);
      const usedMinute = Number(countSinceStmt.get(pid, now - MINUTE_MS)?.cnt ?? 0);
      const usedHour = Number(countSinceStmt.get(pid, now - HOUR_MS)?.cnt ?? 0);
      const usedDay = Number(countSinceStmt.get(pid, now - DAY_MS)?.cnt ?? 0);
      const usedWeek = Number(countSinceStmt.get(pid, now - WEEK_MS)?.cnt ?? 0);
      const cooling = Boolean(state && state.cooldown_until > now);

      snapshot[pid] = {
        used: {
          minute: usedMinute,
          ...(policy.perHour ? { hour: usedHour } : {}),
          ...(policy.perDay ? { day: usedDay } : {}),
          ...(policy.perWeek ? { week: usedWeek } : {})
        },
        limits: {
          ...(policy.minIntervalMs ? { minIntervalMs: policy.minIntervalMs } : {}),
          ...(policy.perMinute ? { perMinute: policy.perMinute } : {}),
          ...(policy.perHour ? { perHour: policy.perHour } : {}),
          ...(policy.perDay ? { perDay: policy.perDay } : {}),
          ...(policy.perWeek ? { perWeek: policy.perWeek } : {})
        },
        cooldownActive: cooling,
        ...(cooling ? {
          cooldownUntil: new Date(state.cooldown_until).toISOString(),
          cooldownRemainingSec: Math.ceil((state.cooldown_until - now) / 1000),
          cooldownReason: state.last_error_code || 'COOLDOWN',
          cooldownMessage: state.last_message || ''
        } : {})
      };
    }
    return snapshot;
  }

  function replaceFeed(feedId, entries, ttlMs, meta = {}, now = Date.now()) {
    db.exec('BEGIN');
    try {
      deleteFeedItemsStmt.run(feedId);
      for (const [key, val] of entries) {
        insertFeedItemStmt.run(feedId, String(key).toLowerCase(), JSON.stringify(val));
      }
      upsertFeedMetaStmt.run(feedId, now, now + ttlMs, entries.length, JSON.stringify(meta || {}));
      db.exec('COMMIT');
      return { feedId, entryCount: entries.length, expiresAt: new Date(now + ttlMs).toISOString() };
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  function lookupFeedItem(feedId, key) {
    const row = getFeedItemStmt.get(feedId, String(key || '').toLowerCase());
    if (!row) return null;
    try { return JSON.parse(row.value_json); } catch { return null; }
  }

  function getFeedMeta(feedId) {
    const row = getFeedMetaStmt.get(feedId);
    if (!row) return null;
    let meta = {};
    try { meta = row.meta_json ? JSON.parse(row.meta_json) : {}; } catch { meta = {}; }
    return {
      feedId: row.feed_id,
      fetchedAt: new Date(row.fetched_at).toISOString(),
      expiresAt: new Date(row.expires_at).toISOString(),
      expired: row.expires_at < Date.now(),
      entryCount: Number(row.entry_count),
      meta
    };
  }

  function listFeeds(now = Date.now()) {
    return listFeedsStmt.all().map(row => {
      let meta = {};
      try { meta = row.meta_json ? JSON.parse(row.meta_json) : {}; } catch { meta = {}; }
      return {
        feedId: row.feed_id,
        fetchedAt: new Date(row.fetched_at).toISOString(),
        expiresAt: new Date(row.expires_at).toISOString(),
        expired: row.expires_at < now,
        entryCount: Number(row.entry_count),
        meta
      };
    });
  }

  return {
    acquireSlot,
    recordOutcome,
    clearCooldown,
    getQuotaSnapshot,
    replaceFeed,
    lookupFeedItem,
    getFeedMeta,
    listFeeds
  };
}
