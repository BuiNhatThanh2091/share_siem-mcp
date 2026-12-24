import test from 'node:test';
import assert from 'node:assert/strict';
import {closeOffenses} from './src/qr-close.mjs';

const origin = 'https://qradar-aeon.your-domain.example.com';

test('close mode refuses without confirm=true or closeReasonId', async () => {
  await assert.rejects(
    closeOffenses({qradarOrigin: origin, mode: 'close', ids: [442940], closeReasonId: 2}),
    /QR_CLOSE_CONFIRM_REQUIRED/
  );
  await assert.rejects(
    closeOffenses({qradarOrigin: origin, mode: 'close', ids: [442940], confirm: true}),
    /CLOSE_REASON_ID_REQUIRED/
  );
});

test('preview mode inspects explicit IDs and never sends close mode', async () => {
  const calls = [];
  const deps = {
    getExt: async () => ({
      closeOffense: async args => {
        calls.push(args);
        return {mode: 'preview', offense: {id: args.offenseId, isClosed: args.offenseId === 1}, closeable: args.offenseId !== 1};
      },
    }),
  };
  const res = await closeOffenses({qradarOrigin: origin, ids: [442940, 1, 442940]}, deps);
  assert.equal(calls.length, 2, 'duplicate IDs must be deduplicated');
  assert.ok(calls.every(c => c.mode === 'preview'));
  assert.equal(res.closeable, 1);
  assert.equal(res.alreadyClosed, 1);
});

test('time window mode collects open offenses in [from,to) and enforces maxOffenses', async () => {
  const calls = [];
  const deps = {
    inventory: async (_ext, args) => {
      assert.equal(args.status, 'open');
      return {total: 2, more: false, rangeVerified: true, partial: false, offenses: [{id: 442940}, {id: 442941}]};
    },
    getExt: async () => ({
      closeOffense: async args => {
        calls.push(args);
        return {mode: 'close', offenseId: args.offenseId, verified: true, skipped: false};
      },
    }),
  };

  await assert.rejects(
    closeOffenses({
      qradarOrigin: origin, mode: 'close', confirm: true, closeReasonId: 2, maxOffenses: 1,
      from: '2026-12-12T12:00:00+07:00', to: '2026-12-12T14:00:00+07:00',
    }, deps),
    /QR_CLOSE_MAX_EXCEEDED_2_OF_1/
  );

  const res = await closeOffenses({
    qradarOrigin: origin, mode: 'close', confirm: true, closeReasonId: 2, closeNote: 'Verified FP',
    from: '2026-12-12T12:00:00+07:00', to: '2026-12-12T14:00:00+07:00',
  }, deps);
  assert.equal(res.closedVerified, 2);
  assert.equal(res.unverified, 0);
  assert.equal(calls[0].closeReasonId, 2);
  assert.equal(calls[0].closeNote, 'Verified FP');
});

test('reasons mode delegates directly and rejects non-extension transport', async () => {
  await assert.rejects(
    closeOffenses({qradarOrigin: origin, mode: 'reasons', browserSource: 'cdp'}),
    /EDGE_EXTENSION_REQUIRED/
  );
  const res = await closeOffenses({qradarOrigin: origin, mode: 'reasons'}, {
    getExt: async () => ({
      closeOffense: async args => {
        assert.equal(args.mode, 'reasons');
        return {reasons: [{id: 1, label: 'Non-Issue'}]};
      },
    }),
  });
  assert.equal(res.reasons[0].id, 1);
});
