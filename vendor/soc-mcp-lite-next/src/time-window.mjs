const TIME_FIELDS = [
  'local_insert_ts',
  'source_insert_ts',
  'observation_time',
  'creation_time',
  'detection_timestamp',
  'last_modified_ts',
  'last_update_timestamp',
  'createdAt',
  'created_at',
  'startDate',
  'updatedAt',
  'updated_at',
  '@timestamp',
  'timestamp',
  'time',
  'date'
];

export function parseRowTimestampMs(value) {
  if (value == null || value === '') return null;
  if (typeof value === 'number' && Number.isFinite(value)) {
    if (value > 1e12) return Math.round(value);
    if (value > 1e9) return Math.round(value * 1000);
    return null;
  }
  const raw = String(value).trim();
  if (!raw) return null;
  if (/^\d{10,13}$/.test(raw)) return parseRowTimestampMs(Number(raw));

  // Normalize ordinal suffixes (e.g. "Dec 17th 2026" -> "Dec 17 2026")
  const normalized = raw.replace(/\b(\d{1,2})(?:st|nd|rd|th)\b/gi, '$1');
  const direct = Date.parse(normalized);
  if (Number.isFinite(direct)) return direct;

  // Support DD/MM/YYYY[ HH:mm[:ss]]
  const dmy = normalized.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})(?:[,\s]+(\d{1,2}):(\d{2})(?::(\d{2}))?)?$/);
  if (dmy) {
    const [, d, m, y, hh = '0', mm = '0', ss = '0'] = dmy;
    const ms = new Date(Number(y), Number(m) - 1, Number(d), Number(hh), Number(mm), Number(ss)).getTime();
    return Number.isFinite(ms) ? ms : null;
  }
  return null;
}

export function extractTimestampFromObject(obj) {
  if (!obj || typeof obj !== 'object') return null;
  for (const field of TIME_FIELDS) {
    if (field in obj) {
      const ms = parseRowTimestampMs(obj[field]);
      if (ms !== null) return ms;
    }
  }
  return null;
}

export function filterItemsByWindow(items, { windowMinutes = null, anchorNow = false, nowMs = Date.now(), getTimestampMs = x => x?.timestampMs ?? null } = {}) {
  if (!Number.isInteger(windowMinutes) || windowMinutes <= 0) {
    return { items, windowApplied: false };
  }
  const stamped = items.map(item => ({ item, ts: getTimestampMs(item) }));
  const validTs = stamped.map(x => x.ts).filter(ts => typeof ts === 'number' && Number.isFinite(ts));
  if (!validTs.length) {
    return {
      items,
      windowApplied: false,
      windowMinutes,
      anchorNow: Boolean(anchorNow),
      windowWarning: 'NO_PARSEABLE_TIMESTAMPS'
    };
  }
  const anchorMs = anchorNow ? nowMs : Math.max(...validTs);
  const cutoffMs = anchorMs - windowMinutes * 60_000;
  const filtered = stamped.filter(x => x.ts !== null && x.ts >= cutoffMs).map(x => x.item);
  return {
    items: filtered,
    windowApplied: true,
    windowMinutes,
    anchorNow: Boolean(anchorNow),
    newestAt: validTs.length ? new Date(Math.max(...validTs)).toISOString() : null,
    cutoffAt: new Date(cutoffMs).toISOString()
  };
}
