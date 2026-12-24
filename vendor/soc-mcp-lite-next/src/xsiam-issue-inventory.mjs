import { extractTimestampFromObject, filterItemsByWindow, parseRowTimestampMs } from './time-window.mjs';

function extractTimestampFromText(text) {
  if (!text) return null;
  const patterns = [
    /\b\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b/,
    /\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}(?:st|nd|rd|th)?,?\s+\d{4}(?:,?\s+\d{1,2}:\d{2}(?::\d{2})?(?:\s*[AP]M)?)?\b/i,
    /\b\d{1,2}\/\d{1,2}\/\d{4}(?:[,\s]+\d{1,2}:\d{2}(?::\d{2})?)?\b/
  ];
  for (const re of patterns) {
    const m = String(text).match(re);
    if (m) {
      const ms = parseRowTimestampMs(m[0]);
      if (ms !== null) return ms;
    }
  }
  return null;
}

async function waitForGridReady(page, { timeoutMs = 15000 } = {}) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const ready = await page.evaluate(() => {
      const visible = el => Boolean(el && el.getClientRects().length && getComputedStyle(el).visibility !== 'hidden');
      const hasSkeleton = [...document.querySelectorAll('[class*="skeleton" i], .ag-overlay-loading-center, [aria-busy="true"], mat-spinner, u-spinner')].some(visible);
      const rows = [...document.querySelectorAll('[role="row"],.ag-row,tbody tr')];
      const hasContentRow = rows.some(r => {
        if (r.querySelector('[role="columnheader"],th')) return false;
        const txt = (r.innerText || '').trim();
        return Boolean(txt || r.getAttribute('data-issue-id') || r.getAttribute('data-alert-id') || r.__AG_fixture || r.__agComponent);
      });
      const text = document.body.innerText || '';
      const isZero = /\b0\s+(?:out of\s+[\d,]+\s+)?results\b/i.test(text) || /no\s+rows\s+to\s+show/i.test(text);
      return !hasSkeleton && (hasContentRow || isZero);
    }).catch(() => true);
    if (ready) return;
    await new Promise(r => setTimeout(r, 250));
  }
}

// Read the operator's current virtual or DOM grid. Never navigate away or rewrite filters.
export async function collectGridInventory(page, { platform = 'XSIAM', windowMinutes = null, anchorNow = false, nowMs = Date.now(), refresh = false, maxSteps = 600, settleMs = 150 } = {}) {
  const effectiveAnchorNow = Boolean(anchorNow && platform === 'XSIAM');
  if (platform === 'XSIAM' && !/\/issues\/?$/.test(new URL(page.url()).pathname)) {
    throw Error('XSIAM_ISSUES_VIEW_REQUIRED');
  }
  if (refresh) {
    await page.reload({ waitUntil: 'domcontentloaded', timeout: 60000 });
  }
  await waitForGridReady(page);

  const rows = new Map();
  const read = async (move = false, restore = null) => page.evaluate(({ move, restore }) => {
    const text = document.body.innerText;
    const totalMatch = text.match(/([\d,]+)\s+out of\s+[\d,]+\s+results/i) || text.match(/([\d,]+)\s+results/i) || text.match(/List of cases\s*\((\d+)/i);
    const result = [];
    const add = (data, rowText = '') => {
      if (!data || typeof data !== 'object') return;
      const id = data.alert_id ?? data.issue_id ?? data.alertId ?? data.issueId ?? data.internal_id ?? data.caseId ?? data.id ?? data._id;
      if (id != null && /^[A-Za-z0-9_-]{1,80}$/.test(String(id))) {
        result.push({ issueId: String(id), data, text: rowText || undefined });
      }
    };
    for (const row of document.querySelectorAll('[role="row"],.ag-row,tbody tr')) {
      if (row.querySelector('[role="columnheader"],th')) continue;
      const rowText = (row.innerText || '').trim();
      const node = row.__agComponent?.rowNode || row.__agComponent?.ctrl?.rowNode;
      add(node?.data, rowText);
      for (const key of Object.keys(row).filter(k => k.startsWith('__AG_'))) {
        add(row[key]?.renderedRow?.rowNode?.data, rowText);
      }
      for (const key of Object.keys(row).filter(k => k.startsWith('__reactProps'))) {
        const props = row[key];
        add(props?.data, rowText);
        add(props?.rowNode?.data, rowText);
        add(props?.node?.data, rowText);
      }
      const id = row.getAttribute('data-issue-id') || row.getAttribute('data-alert-id') || row.getAttribute('data-id');
      if (id && /^[A-Za-z0-9_-]{1,80}$/.test(id)) result.push({ issueId: id, text: rowText });
      for (const cell of row.querySelectorAll('[col-id="alert_id"],[col-id="issue_id"],[data-field="alert_id"],[data-field="issue_id"]')) {
        const value = cell.innerText.trim();
        if (/^\d+$/.test(value)) result.push({ issueId: value, text: rowText });
      }
      for (const a of row.querySelectorAll('a[href]')) {
        const m = a.getAttribute('href').match(/\/(?:issues|alerts|case)\/([A-Za-z0-9_-]+)(?:[/?#]|$)/);
        if (m?.[1]) result.push({ issueId: m[1], text: rowText });
      }
    }
    const containers = [...document.querySelectorAll('.ag-body-viewport,.ag-center-cols-viewport,[role="rowgroup"],cdk-virtual-scroll-viewport,.table-responsive')]
      .filter(e => e.clientHeight > 0 && e.scrollHeight > e.clientHeight + 2);
    const scroller = containers.sort((a, b) => b.scrollHeight - a.scrollHeight)[0];
    const position = scroller ? { top: scroller.scrollTop, left: scroller.scrollLeft } : null;
    if (scroller && restore) { scroller.scrollTop = restore.top; scroller.scrollLeft = restore.left; }
    if (scroller && move) scroller.scrollTop = Math.min(scroller.scrollHeight, scroller.scrollTop + Math.max(100, scroller.clientHeight * 0.8));
    const filterStart = text.indexOf('Observation Time');
    const filterEnd = text.indexOf('Basic Mode');
    const filterText = filterStart >= 0
      ? text.slice(filterStart, filterEnd > filterStart ? filterEnd : filterStart + 1500)
      : text.slice(0, 800);
    return {
      rows: result,
      uiTotalCount: totalMatch ? Number(totalMatch[1].replaceAll(',', '')) : null,
      position,
      atEnd: !scroller || scroller.scrollTop + scroller.clientHeight >= scroller.scrollHeight - 2,
      filterText
    };
  }, { move, restore });

  const initial = await read();
  let snapshot = initial;
  let steps = 0;
  let unchanged = 0;
  let newestMs = null;
  let pastCutoffSteps = 0;
  let crossedCutoff = false;
  const hasWindow = Number.isInteger(windowMinutes) && windowMinutes > 0;

  try {
    if (initial.position) await read(false, { top: 0, left: initial.position.left });
    for (; steps < maxSteps; steps++) {
      snapshot = await read();
      const before = rows.size;
      let batchTsCount = 0;
      let batchOlderCount = 0;
      for (const row of snapshot.rows) {
        const ts = extractTimestampFromObject(row.data) ?? extractTimestampFromText(row.text);
        if (ts !== null) {
          if (newestMs === null || ts > newestMs) newestMs = ts;
          batchTsCount++;
          const anchorMs = effectiveAnchorNow ? nowMs : newestMs;
          if (hasWindow && anchorMs !== null && ts < anchorMs - windowMinutes * 60_000) {
            batchOlderCount++;
          }
        }
        rows.set(row.issueId, { ...row, timestampMs: ts });
      }
      unchanged = rows.size === before ? unchanged + 1 : 0;
      if (hasWindow && batchTsCount > 0 && batchOlderCount === batchTsCount) {
        pastCutoffSteps++;
        if (pastCutoffSteps >= 2) {
          crossedCutoff = true;
          break;
        }
      } else if (batchTsCount > 0) {
        pastCutoffSteps = 0;
      }
      if (snapshot.uiTotalCount !== null && rows.size === snapshot.uiTotalCount) break;
      if (snapshot.atEnd && unchanged >= Math.ceil(10000 / Math.max(25, settleMs))) break;
      await read(true);
      await new Promise(r => setTimeout(r, settleMs));
    }
  } finally {
    if (initial.position) await read(false, initial.position);
  }

  const final = await read();
  const filtersUnchanged = initial.filterText === final.filterText;
  const rawList = [...rows.values()];
  const windowed = filterItemsByWindow(rawList, { windowMinutes, anchorNow: effectiveAnchorNow, nowMs, getTimestampMs: r => r.timestampMs });
  const finalRows = windowed.items.map(({ timestampMs, ...rest }) => (timestampMs !== null ? { ...rest, timestampMs } : rest));
  const windowComplete = windowed.windowApplied ? Boolean(crossedCutoff || snapshot.atEnd || (initial.uiTotalCount !== null && rows.size === initial.uiTotalCount)) : null;
  const coverageVerified = windowed.windowApplied
    ? Boolean(filtersUnchanged && windowComplete)
    : Boolean(filtersUnchanged && initial.uiTotalCount !== null && rows.size === initial.uiTotalCount);

  return {
    platform,
    url: page.url(),
    operation: 'issue_inventory',
    collectionScope: windowed.windowApplied ? 'CURRENT_FILTERED_WINDOW' : 'CURRENT_FILTERED_VIEW',
    uiTotalCount: initial.uiTotalCount,
    scannedCount: rawList.length,
    collectedCount: finalRows.length,
    issueIds: finalRows.map(r => r.issueId),
    rows: finalRows,
    coverageVerified,
    filtersUnchanged,
    filterText: initial.filterText,
    extractionPartial: !coverageVerified,
    scrollSteps: steps,
    observedAt: new Date().toISOString(),
    ...(windowed.windowApplied ? {
      windowMinutes: windowed.windowMinutes,
      anchorNow: windowed.anchorNow,
      newestAt: windowed.newestAt,
      cutoffAt: windowed.cutoffAt,
      windowComplete
    } : {}),
    ...(windowed.windowWarning ? { windowWarning: windowed.windowWarning } : {})
  };
}

export const collectXsiamIssueInventory = (page, opts = {}) => collectGridInventory(page, { platform: 'XSIAM', ...opts });
