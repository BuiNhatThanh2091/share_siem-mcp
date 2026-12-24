export const DEFAULT_MODE_B_SCOPE = Object.freeze({
  status: 'Open',
  assignee: process.env.THEHIVE_ASSIGNEE || 'YOUR_THEHIVE_NAME',
  customer: 'ALL'
});

/**
 * Resolve effective Mode B / Close Only business scope with authoritative defaults.
 * Preserves explicit operator overrides (`assignee: 'ALL'` clears assignee filter).
 */
export function resolveEffectiveScope(filters = {}, { requireOpen = false } = {}) {
  const src = filters && typeof filters === 'object' ? filters : {};
  const rawStatus = typeof src.status === 'string' ? src.status.trim() : '';
  const status = requireOpen
    ? 'Open'
    : !rawStatus
      ? DEFAULT_MODE_B_SCOPE.status
      : rawStatus.toUpperCase() === 'ALL'
        ? undefined
        : rawStatus;
  const rawAssignee = typeof src.assignee === 'string' ? src.assignee.trim() : '';
  const assignee = !rawAssignee
    ? DEFAULT_MODE_B_SCOPE.assignee
    : rawAssignee.toUpperCase() === 'ALL'
      ? undefined
      : rawAssignee;
  const rawCustomer = typeof src.customer === 'string' ? src.customer.trim() : '';
  const customer = !rawCustomer || rawCustomer.toUpperCase() === 'ALL'
    ? DEFAULT_MODE_B_SCOPE.customer
    : rawCustomer;
  const rawTag = typeof src.tag === 'string' ? src.tag.trim() : '';
  const tag = !rawTag || rawTag.toUpperCase() === 'ALL' ? undefined : rawTag;
  return {
    ...(status !== undefined ? { status } : {}),
    ...(assignee !== undefined ? { assignee } : {}),
    ...(tag !== undefined ? { tag } : {}),
    customer
  };
}

export function hasAnomalyTag(tags) {
  return Array.isArray(tags) && tags.some(t => typeof t === 'string' && t.trim().toLowerCase() === 'anomaly');
}

export function hasAnomalyTitle(title) {
  return typeof title === 'string' && /\banomaly\b/i.test(title);
}

export function isAnomalyCase(c) {
  return Boolean(c && (c.skippedAnomalyTag === true || hasAnomalyTag(c.tags) || hasAnomalyTag(c.writeState?.tags) || hasAnomalyTitle(c.title)));
}

export function hasNoiboTag(tags) {
  return Array.isArray(tags) && tags.some(t => typeof t === 'string' && t.trim().toLowerCase() === 'noibo');
}

export function isOnlyNoiboTags(tags, caseRecord = null) {
  if (!Array.isArray(tags)) return false;
  const normalized = tags.map(t => String(t || '').trim().toLowerCase()).filter(Boolean);
  if (!normalized.includes('noibo')) return false;
  // Preserve kh=<customer> only if customFields.kH is absent so customer identity is never lost.
  const hasCustomerField = Boolean(caseRecord?.customer && !normalized.some(t => /^kh=/i.test(t) && t === `kh=${String(caseRecord.customer).toLowerCase()}`));
  const allowed = normalized.filter(t => t === 'noibo' || (!hasCustomerField && /^kh=/i.test(t)));
  return allowed.length === normalized.length;
}

export function normalizeAlertTitle(title) {
  const s = String(title || '').normalize('NFC').split(/\s*\|\s*Context:/i)[0];
  return s
    .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, '<uuid>')
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, '<ip>')
    .replace(/\b(?:[0-9a-f]{0,4}:){2,}[0-9a-f]{0,4}\b/gi, '<ip>')
    .replace(/(?:[A-Za-z]:\\[^\s]*\\temp\\|\/tmp\/)[^\s,;\]"']+/gi, '<temp>')
    .replace(/\bpid\s*[:=]?\s*\d+\b/gi, 'pid <pid>')
    .replace(/\buser(?:name)?\s*[:=]?\s*[^\s|,;\]"']+/gi, 'user <user>')
    .replace(/\bsource(?:\s+ip)?\s*[:=]?\s*[^\s|,;\]"']+/gi, 'source <ip>')
    .replace(/\bhost(?:name)?\s*[:=]?\s*[^\s|,;\]"']+/gi, 'host <host>')
    .replace(/\bon\s+[a-z0-9][a-z0-9._-]{2,}\b/gi, 'on <host>')
    .replace(/\b\d{5,}\b/g, '<n>')
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase();
}

export function selectAlertSamples(alerts, { inventoryComplete = false, liveReadVerified = false, sameNameSampleSize = 1 } = {}) {
  if (!inventoryComplete || (!alerts.length && !liveReadVerified)) {
    throw Error('ALERT_INVENTORY_NOT_VERIFIED');
  }
  if (!Array.isArray(alerts) || alerts.some(a => !a?.alertId || typeof a.alertId !== 'string')) {
    throw Error('INVALID_ALERT_INVENTORY');
  }
  if (new Set(alerts.map(a => a.alertId)).size !== alerts.length) {
    throw Error('INVALID_ALERT_INVENTORY');
  }
  if (!Number.isInteger(sameNameSampleSize) || sameNameSampleSize < 1 || sameNameSampleSize > 3) {
    throw Error('INVALID_SAME_NAME_SAMPLE_SIZE');
  }

  const severityRank = a => ({ critical: 4, high: 3, medium: 2, low: 1 }[String(a.severity || '').toLowerCase()] || 0);
  const ordered = [...alerts].sort(
    (a, b) =>
      severityRank(b) - severityRank(a) ||
      String(a.timestamp || a.date || '').localeCompare(String(b.timestamp || b.date || '')) ||
      a.alertId.localeCompare(b.alertId)
  );

  const groups = new Map();
  for (const a of ordered) {
    const rawName = String(a.title || a.rule || '').normalize('NFC').replace(/\s+/g, ' ').trim();
    const norm = normalizeAlertTitle(a.title || a.rule || '');
    const key = norm || `missing:${a.alertId}`;
    if (!groups.has(key)) {
      groups.set(key, { alertName: rawName || null, normalizedTitle: norm || null, ids: [] });
    }
    groups.get(key).ids.push(a.alertId);
  }

  const n = alerts.length;
  const d = groups.size;
  const samplingStrategy = !n
    ? 'NO_ALERTS_VERIFIED'
    : d === 1
      ? 'ALL_SAME_NAME'
      : d < n
        ? 'MIXED_NAMES'
        : 'ALL_DISTINCT_NAMES';

  const allDistinct = Boolean(n) && d === n;
  const groupReps = [...groups.values()].map(g => g.ids[0]);
  const sampledAlertIds = !n
    ? []
    : allDistinct
      ? ordered.slice(0, Math.min(3, n)).map(a => a.alertId)
      : d === 1
        ? ordered.slice(0, Math.min(sameNameSampleSize, 3, n)).map(a => a.alertId)
        : groupReps;

  const omittedBehaviorGroups = allDistinct
    ? Math.max(0, n - sampledAlertIds.length)
    : Math.max(0, d - (d === 1 ? (sampledAlertIds.length ? 1 : 0) : sampledAlertIds.length));

  return {
    totalAlerts: n,
    distinctAlertNames: d,
    samplingStrategy,
    alertGroups: [...groups.values()].map(g => ({
      alertName: g.alertName,
      normalizedTitle: g.normalizedTitle,
      totalCount: g.ids.length,
      representativeAlertIds: sampledAlertIds.filter(id => g.ids.includes(id))
    })),
    sampledAlertIds,
    coverageComplete: omittedBehaviorGroups === 0,
    omittedBehaviorGroups,
    inventoryComplete: true
  };
}

export function evaluateSamplingCoverage(inventory, rawPreviewAlertIds = [], { evidenceLimitation = null } = {}) {
  if (!inventory || !inventory.inventoryComplete) {
    throw Error('ALERT_INVENTORY_NOT_VERIFIED');
  }
  const sampling = inventory.sampling || selectAlertSamples(inventory.alerts || [], {
    inventoryComplete: true,
    liveReadVerified: true
  });
  const acquiredSet = new Set((rawPreviewAlertIds || []).map(String));
  if (sampling.totalAlerts === 0) {
    return {
      sufficient: true,
      strategy: sampling.samplingStrategy,
      requiredAlertIds: [],
      acquiredAlertIds: [],
      missingAlertIds: [],
      evidenceLimitation: evidenceLimitation || null
    };
  }
  const required = sampling.sampledAlertIds || [];
  const missingAlertIds = required.filter(id => !acquiredSet.has(id));
  const sufficient = missingAlertIds.length === 0 || Boolean(evidenceLimitation && String(evidenceLimitation).trim());
  return {
    sufficient,
    strategy: sampling.samplingStrategy,
    requiredAlertIds: required,
    acquiredAlertIds: [...acquiredSet],
    missingAlertIds,
    evidenceLimitation: evidenceLimitation || null
  };
}

export function validateModeBDecision({
  caseRecord,
  workflowAction,
  classification,
  closeSummary,
  descriptionDraft,
  alertCount = 0,
  inventoryVerified = false,
  modeBSemantic = false,
  explicitOperatorAction = false,
  analystNote = '',
  evidenceLimitation = '',
  significantSuspicion = false,
  actualImpact = false
}) {
  if (isAnomalyCase(caseRecord)) {
    throw Error('MODE_B_ANOMALY_CASE_SKIPPED');
  }

  const noibo = hasNoiboTag(caseRecord?.tags);

  if (classification === 'True Positive') {
    if (workflowAction !== 'FILL_ONLY') {
      throw Error('TRUE_POSITIVE_MUST_BE_FILL_ONLY');
    }
    if (!String(analystNote || '').trim()) {
      throw Error('TRUE_POSITIVE_REQUIRES_ANALYST_NOTE');
    }
  }

  if (significantSuspicion || actualImpact) {
    if (workflowAction !== 'FILL_ONLY') {
      throw Error('SUSPICION_OR_IMPACT_MUST_BE_FILL_ONLY');
    }
  }

  // Verified zero-alert Mode B branch
  if (modeBSemantic && inventoryVerified && alertCount === 0) {
    if (workflowAction !== 'CLOSE_ONLY') {
      throw Error('ZERO_ALERT_MODE_B_MUST_BE_CLOSE_ONLY');
    }
    const resolvedClassification = classification || 'Indeterminate';
    if (resolvedClassification !== 'Indeterminate') {
      throw Error('ZERO_ALERT_CLOSE_ONLY_MUST_BE_INDETERMINATE');
    }
    if (String(closeSummary || 'Chưa phát hiện bất thường') !== 'Chưa phát hiện bất thường') {
      throw Error('CLOSE_SUMMARY_MUST_MATCH_BUSINESS_POLICY');
    }
    if (descriptionDraft && String(descriptionDraft).trim()) {
      throw Error('ZERO_ALERT_MUST_NOT_CREATE_DESCRIPTION');
    }
    const needsTagNormalization = !isOnlyNoiboTags(caseRecord?.tags, caseRecord);
    return {
      action: 'CLOSE_ONLY',
      classification: 'Indeterminate',
      closeSummary: 'Chưa phát hiện bất thường',
      needsTagNormalization,
      targetTags: needsTagNormalization ? ['noibo'] : null
    };
  }

  // Alert-bearing Mode B semantic routing
  if (modeBSemantic && alertCount > 0) {
    if (!explicitOperatorAction && !significantSuspicion && !actualImpact && classification !== 'True Positive' && !String(evidenceLimitation || '').trim()) {
      if (noibo && workflowAction === 'FILL_AND_CLOSE') {
        throw Error('NOIBO_DEFAULTS_TO_CLOSE_ONLY_UNLESS_EXPLICIT_OPERATOR_ACTION');
      }
      if (!noibo && workflowAction === 'CLOSE_ONLY') {
        throw Error('NON_NOIBO_DEFAULTS_TO_FILL_AND_CLOSE');
      }
    }
  }

  if (workflowAction === 'CLOSE_ONLY') {
    const resolvedClass = modeBSemantic ? classification : (classification || 'Indeterminate');
    if (modeBSemantic && !['False Positive', 'Indeterminate'].includes(String(resolvedClass || ''))) {
      throw Error('MODE_B_CLOSE_ONLY_CLASSIFICATION_NOT_ELIGIBLE');
    }
    if (!modeBSemantic && String(resolvedClass) !== 'Indeterminate') {
      throw Error('CLOSE_ONLY_CLASSIFICATION_MUST_BE_INDETERMINATE');
    }
    if (String(closeSummary || 'Chưa phát hiện bất thường') !== 'Chưa phát hiện bất thường') {
      throw Error('CLOSE_SUMMARY_MUST_MATCH_BUSINESS_POLICY');
    }
    return {
      action: 'CLOSE_ONLY',
      classification: resolvedClass,
      closeSummary: 'Chưa phát hiện bất thường',
      needsTagNormalization: false,
      targetTags: null
    };
  }

  if (workflowAction === 'FILL_AND_CLOSE') {
    if (!['False Positive', 'Indeterminate'].includes(String(classification || ''))) {
      throw Error('FILL_AND_CLOSE_CLASSIFICATION_NOT_ELIGIBLE');
    }
    if (String(closeSummary || 'Chưa phát hiện bất thường') !== 'Chưa phát hiện bất thường') {
      throw Error('CLOSE_SUMMARY_MUST_MATCH_BUSINESS_POLICY');
    }
    return {
      action: 'FILL_AND_CLOSE',
      classification,
      closeSummary: 'Chưa phát hiện bất thường',
      needsTagNormalization: false,
      targetTags: null
    };
  }

  if (workflowAction === 'FILL_ONLY') {
    if (!['True Positive', 'False Positive', 'Indeterminate', 'Chưa đủ bằng chứng'].includes(String(classification || ''))) {
      throw Error('FILL_ONLY_CLASSIFICATION_REQUIRED');
    }
    return {
      action: 'FILL_ONLY',
      classification,
      closeSummary: null,
      needsTagNormalization: false,
      targetTags: null
    };
  }

  throw Error('CASE_WORKFLOW_ACTION_UNSUPPORTED');
}

const V10_LABELS = [
  { key: 'priority', prefix: '- **Mức độ (Priority):**' },
  { key: 'tpFp', prefix: '- **Tấn công (True/False positive):**' },
  { key: 'attackType', prefix: '- **Loại tấn công (Attack type):**' },
  { key: 'successFail', prefix: '- **Tấn công thành công/thất bại: **' },
  { key: 'impactNow', prefix: '- **Impact now:**' },
  { key: 'futureRisk', prefix: '- **Future Impact/Risk:**' },
  { key: 'nextstep', prefix: '- **Nextstep:**' },
  { key: 'recommendation', prefix: '- **Khuyến nghị cho KH/Recommendation: **' },
  { key: 'when', prefix: '- **Thời gian đầu ghi nhận (When):**' },
  { key: 'what', prefix: '- **Hành vi ghi nhận (What)**' },
  { key: 'status', prefix: '- **Trạng thái Protection (Status)(Firewall, AV, DLP, ...):**' },
  { key: 'where', prefix: '- **Nguồn log (Where):**' },
  { key: 'how', prefix: '- **Bằng cách nào (How):**' },
  { key: 'who', prefix: '- **Nhân tố thực hiện (Who):**' },
  { key: 'further', prefix: '- **Các phân tích thêm (Futher investigate):**' }
];

export function validateDescriptionV10V11(draft, expectedPriority = 'Medium') {
  const errors = [];
  if (typeof draft !== 'string' || !draft.trim()) {
    return { valid: false, errors: ['DESCRIPTION_EMPTY'] };
  }

  const lines = draft.replace(/\r\n/g, '\n').split('\n');
  if (!lines.some(l => l.trim() === '_Case General INFO_')) {
    errors.push('MISSING_SECTION_CASE_GENERAL_INFO');
  }
  if (!lines.some(l => l.trim() === '_Case Detail INFO_(4W1H)')) {
    errors.push('MISSING_SECTION_CASE_DETAIL_INFO');
  }

  const labelIndices = [];
  let searchFrom = 0;
  for (const label of V10_LABELS) {
    const idx = lines.findIndex((l, i) => i >= searchFrom && l.startsWith(label.prefix));
    if (idx === -1) {
      errors.push(`MISSING_OR_OUT_OF_ORDER_LABEL:${label.key}`);
    } else {
      labelIndices.push({ ...label, idx, inline: lines[idx].slice(label.prefix.length).trim() });
      searchFrom = idx + 1;
    }
  }

  const byKey = Object.fromEntries(labelIndices.map(x => [x.key, x]));

  if (byKey.priority && byKey.priority.inline !== expectedPriority) {
    errors.push('PRIORITY_MUST_BE_' + expectedPriority.toUpperCase());
  }

  if (byKey.what && byKey.how && byKey.what.inline !== byKey.how.inline) {
    errors.push('HOW_MUST_MATCH_WHAT_VERBATIM');
  }

  if (byKey.what && /\b\d+\s+(?:sự kiện|events?|lần|lượt)\b/i.test(byKey.what.inline)) {
    errors.push('WHAT_MUST_NOT_CONTAIN_EVENT_COUNT');
  }

  if (byKey.when && /(?:\+07:00|UTC|GMT|Z)\s*$/i.test(byKey.when.inline)) {
    errors.push('WHEN_MUST_NOT_CONTAIN_TIMEZONE_SUFFIX');
  }

  const getChildLines = key => {
    const entry = byKey[key];
    if (!entry) return [];
    const pos = labelIndices.findIndex(x => x.key === key);
    const nextIdx = pos >= 0 && pos + 1 < labelIndices.length ? labelIndices[pos + 1].idx : lines.length;
    return lines
      .slice(entry.idx + 1, nextIdx)
      .filter(l => l.trim() !== '' && l.trim() !== '_Case Detail INFO_(4W1H)' && l.trim() !== '```');
  };

  if (byKey.recommendation) {
    if (byKey.recommendation.inline !== '') {
      errors.push('RECOMMENDATION_MUST_BE_ON_NEXT_LINE');
    }
    const recChildren = getChildLines('recommendation');
    if (recChildren.length === 0) {
      errors.push('RECOMMENDATION_REQUIRES_AT_LEAST_ONE_BULLET');
    } else if (recChildren.length > 2) {
      errors.push('RECOMMENDATION_MAX_TWO_BULLETS');
    }
    for (const child of recChildren) {
      if (!/^    - /.test(child)) errors.push('RECOMMENDATION_CHILD_MUST_INDENT_4_SPACES');
      if (/\*\*/.test(child)) errors.push('CHILD_BULLET_MUST_NOT_CONTAIN_BOLD_STARS');
    }
  }

  for (const key of ['who', 'further']) {
    for (const child of getChildLines(key)) {
      if (!/^    - /.test(child) && !/^        - /.test(child)) {
        errors.push(`${key.toUpperCase()}_CHILD_MUST_INDENT_4_SPACES`);
      }
      if (/\*\*/.test(child)) {
        errors.push('CHILD_BULLET_MUST_NOT_CONTAIN_BOLD_STARS');
      }
    }
  }

  return { valid: errors.length === 0, errors };
}
