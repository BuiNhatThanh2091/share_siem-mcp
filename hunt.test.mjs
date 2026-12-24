import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, writeFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {hunt, normalizeTitle, ruleSignature} from './src/hunt.mjs';

function makeEnv() {
  const dir = mkdtempSync(join(tmpdir(), 'siem-hunt-test-'));
  const dbPath = join(dir, 'hunt.sqlite');
  const caseRoot = join(dir, 'Case_mau');
  return {
    dir, dbPath, caseRoot,
    cleanup() { rmSync(dir, {recursive: true, force: true}); },
  };
}

test('normalizeTitle collapses IPs, hashes, timestamps and numbers', () => {
  const a = normalizeTitle('[Case] [AEON] SMB Lateral from 10.1.2.3 #12345 at 2026-12-24T10:00:00Z');
  const b = normalizeTitle('[Case] [VDSC] SMB Lateral from 172.16.8.9 #99999 at 2026-12-25T11:30:00Z');
  assert.equal(ruleSignature(a).id, ruleSignature(b).id);
});

test('sync_local indexes Case_mau incrementally and lowers score for already learned rules', async () => {
  const env = makeEnv();
  try {
    const fs = await import('node:fs');
    fs.mkdirSync(join(env.caseRoot, 'week1'), {recursive: true});
    writeFileSync(join(env.caseRoot, 'week1', 'SSH Authorized Keys File Modification.txt'), 'Case #1 SSH Authorized Keys modified by root');

    const first = await hunt({operation: 'sync_local'}, env);
    assert.equal(first.synced, 1);
    assert.equal(first.unchanged, 0);

    const second = await hunt({operation: 'sync_local'}, env);
    assert.equal(second.synced, 0);
    assert.equal(second.unchanged, 1);

    await hunt({
      operation: 'ingest',
      items: [
        {source: 'thehive', tenant: 'mwg', id: '1', title: 'SSH Authorized Keys File Modification', severity: 'Medium', hasRawRef: true, timestamp: '2026-12-24T01:00:00Z'},
        {source: 'hsp', tenant: 'aeon', id: '2', title: 'Startup Logon Script added to Group Policy Object', severity: 'High', hasRawRef: true, verdict: 'Indeterminate', hasCmdOrHash: true, timestamp: '2026-12-24T02:00:00Z'},
        {source: 'thehive', tenant: 'aeon', id: '3', title: 'Internal backup healthcheck', tags: ['noibo'], severity: 'Low', timestamp: '2026-12-24T03:00:00Z'},
      ],
    }, env);

    const res = await hunt({operation: 'select', topK: 5, cooldownHours: 24}, env);
    assert.equal(res.returned, 2, 'noibo item should be excluded by default');
    assert.equal(res.digest[0].id, '2', 'rare GPO case with raw evidence should outrank rule already in Case_mau');
    assert.ok(res.digest[1].why.includes('seen-in-case-mau'));

    const cooled = await hunt({operation: 'select', topK: 5, cooldownHours: 24}, env);
    assert.equal(cooled.returned, 0, 'recently shown items should respect cooldown');
  } finally {
    env.cleanup();
  }
});

test('select deduplicates same signature, enforces MMR diversity, and records feedback + cursor', async () => {
  const env = makeEnv();
  try {
    await hunt({
      operation: 'ingest',
      items: [
        {source: 'thehive', tenant: 'a', id: '10', title: 'Web Proxy WSA Threat Detection from 10.0.0.1', severity: 'High', hasRawRef: true, timestamp: '2026-12-24T04:00:00Z'},
        {source: 'thehive', tenant: 'a', id: '11', title: 'Web Proxy WSA Threat Detection from 10.0.0.2', severity: 'Medium', hasRawRef: false, timestamp: '2026-12-24T04:05:00Z'},
        {source: 'thehive', tenant: 'a', id: '12', title: 'Web Proxy WSA Threat Detection from 10.0.0.3', severity: 'Low', timestamp: '2026-12-24T04:10:00Z'},
        {source: 'hsp', tenant: 'b', id: '20', title: 'Kerberoasting TGS Request Encryption Downgrade', severity: 'High', hasRawRef: true, verdict: 'False Positive', timestamp: '2026-12-24T05:00:00Z'},
        {source: 'thehive', tenant: 'c', id: '30', title: 'Suspicious Kubernetes Pod Exec Shell', severity: 'Medium', hasRawRef: true, timestamp: '2026-12-24T06:00:00Z'},
      ],
    }, env);

    const cur = await hunt({operation: 'cursor', source: 'thehive'}, env);
    assert.equal(cur.cursors.length, 2);

    const sel = await hunt({operation: 'select', topK: 5, markShown: false}, env);
    assert.equal(sel.uniqueSignatures, 3, 'three Web Proxy rows must collapse into one signature');
    assert.equal(sel.returned, 3);
    assert.ok(sel.digest.some(d => d.id === '10'), 'best representative of cluster is kept');

    await hunt({operation: 'feedback', feedback: 'weak_topic', topic: 'cloud'}, env);
    await hunt({operation: 'feedback', feedback: 'learned', source: 'hsp', tenant: 'b', id: '20', note: 'Understood RC4 TGS downgrade'}, env);
    await hunt({operation: 'feedback', feedback: 'skipped', source: 'thehive', tenant: 'a', id: '10'}, env);

    const after = await hunt({operation: 'select', topK: 5, includeShown: true}, env);
    assert.equal(after.returned, 1, 'learned and skipped items must not reappear');
    assert.equal(after.digest[0].id, '30');

    const stats = await hunt({operation: 'stats'}, env);
    assert.equal(stats.byState.learned, 1);
    assert.equal(stats.byState.skipped, 3, 'skipping cluster representative skips matching signature items');
    assert.ok(stats.skills.some(s => s.topic === 'cloud' && s.level === 'weak'));
  } finally {
    env.cleanup();
  }
});
