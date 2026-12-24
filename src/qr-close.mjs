import {extensionSource} from './extension-source.mjs';
import {webOpenInventory} from './qr-inventory.mjs';

export async function closeOffenses(args, deps = {}) {
  const {
    qradarOrigin,
    mode = 'preview',
    ids,
    from,
    to,
    timeField = 'start_time',
    closeReasonId,
    closeNote = '',
    confirm = false,
    maxOffenses = 20,
    browserSource = 'edge_extension',
  } = args;

  if (browserSource !== 'edge_extension') throw Error('EDGE_EXTENSION_REQUIRED');
  if (!qradarOrigin) throw Error('EDGE_EXTENSION_TARGET_REQUIRED');
  if (!['reasons', 'preview', 'close', 'add_note'].includes(mode)) throw Error('QR_CLOSE_MODE_INVALID');

  if (mode === 'close') {
    if (confirm !== true) throw Error('QR_CLOSE_CONFIRM_REQUIRED');
    if (!Number.isSafeInteger(closeReasonId) || closeReasonId < 1) throw Error('CLOSE_REASON_ID_REQUIRED');
  }
  if (mode === 'add_note') {
    if (!String(closeNote ?? '').trim()) throw Error('CLOSE_NOTE_REQUIRED');
  }

  const getExt = deps.getExt ?? (() => extensionSource('qradar', qradarOrigin));
  const ext = await getExt();

  if (mode === 'reasons') {
    return ext.closeOffense({mode: 'reasons'});
  }

  let targetIds = [];
  let windowInfo = null;
  if (Array.isArray(ids) && ids.length) {
    if (from || to) throw Error('CHOOSE_IDS_OR_TIME_RANGE');
    targetIds = [...new Set(ids)];
  } else if (from && to) {
    const inv = deps.inventory
      ? await deps.inventory(ext, {from, to, status: 'open', timeField, limit: 100})
      : await webOpenInventory(ext, {from, to, status: 'open', timeField, limit: 100});
    targetIds = inv.offenses.map(o => o.id);
    windowInfo = {from, to, timeField, totalOpenInWindow: inv.total, rangeVerified: inv.rangeVerified, partial: inv.partial};
    if (inv.more) {
      throw Error('QR_CLOSE_WINDOW_TOO_LARGE_' + inv.total);
    }
  } else {
    throw Error('OFFENSE_IDS_OR_TIME_RANGE_REQUIRED');
  }

  if (targetIds.length > maxOffenses) {
    throw Error('QR_CLOSE_MAX_EXCEEDED_' + targetIds.length + '_OF_' + maxOffenses);
  }

  const results = [];
  for (const offenseId of targetIds) {
    const res = await ext.closeOffense({
      mode,
      offenseId,
      ...(mode === 'close' ? {closeReasonId, closeNote} : {}),
      ...(mode === 'add_note' ? {closeNote} : {}),
    });
    results.push(res);
  }

  const summary = {
    mode,
    qradarOrigin,
    window: windowInfo,
    totalTargets: targetIds.length,
    ...(mode === 'preview'
      ? {closeable: results.filter(r => r.closeable).length, alreadyClosed: results.filter(r => r.offense?.isClosed).length}
      : mode === 'add_note'
        ? {verified: results.filter(r => r.verified).length, unverified: results.filter(r => !r.verified || r.error).length}
        : {
            closedVerified: results.filter(r => r.verified && !r.skipped).length,
            skippedAlreadyClosed: results.filter(r => r.skipped).length,
            unverified: results.filter(r => !r.verified || r.error).length,
          }),
    results,
  };
  return summary;
}
