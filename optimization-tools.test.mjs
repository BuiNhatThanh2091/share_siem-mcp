import test from 'node:test';
import assert from 'node:assert/strict';
import { elastic, discover, languageSearch, searchDsl, listIndices } from './src/adapters.mjs';
import { searchAlertsFiltered, mergeAlertsToCase } from './src/cases.mjs';
import { hiveQueryPage } from './edge-extension/hiveQueryPage.mjs';
import { hiveMutation } from './edge-extension/hiveMutation.mjs';

test('elastic views returns compact {id, title, timeFieldName} unless raw=true', async () => {
  const full = {
    data_view: [
      { id: 'dv-1', title: 'logs-*', timeFieldName: '@timestamp', namespaces: ['default'], runtimeFieldMap: { foo: {} } },
      { id: 'dv-2', title: 'enrich-hostname', namespaces: ['hsc'] }
    ]
  };
  const compact = await elastic(async () => full, { operation: 'views', spaceUrl: 'https://db-hsoc.your-domain.example.com/s/hsc' });
  assert.deepEqual(compact, {
    data_view: [
      { id: 'dv-1', title: 'logs-*', timeFieldName: '@timestamp' },
      { id: 'dv-2', title: 'enrich-hostname', timeFieldName: null }
    ]
  });
  const raw = await elastic(async () => full, { operation: 'views', raw: true });
  assert.equal(raw, full);
});

test('searchDsl supports wildcard index without time range, returns shards warning instead of throwing, truncates & strips nulls, and builds consoleQuery', async () => {
  const huge = 'A'.repeat(2000);
  const res = await searchDsl(async (path, opts) => {
    assert.equal(path, '/s/hsc/internal/search/es');
    assert.equal(opts.data.params.index, '*hsc*');
    assert.deepEqual(opts.data.params.body.query, { match_all: {} });
    assert.equal(opts.data.params.body.size, 10);
    return {
      isPartial: true,
      rawResponse: {
        timed_out: false,
        _shards: { total: 5, successful: 4, skipped: 0, failed: 1, failures: [{ index: 'bad-idx', shard: 0, reason: { type: 'node_left' } }] },
        hits: {
          total: { value: 12, relation: 'eq' },
          hits: [{ _index: 'logs-akamai.log-hsc', _id: '1', _source: { cliIP: '1.2.3.4', empty: null, nested: { a: null }, big: huge } }]
        }
      }
    };
  }, { spaceUrl: 'https://db-hsoc.your-domain.example.com/s/hsc', index: '*hsc*', rawSource: true, limit: 50 });

  assert.equal(res.total, 12);
  assert.equal(res.shards.failed, 1);
  assert.equal(res.isPartial, true);
  assert.ok(res.warnings.includes('PARTIAL_RESULT'));
  assert.ok(res.warnings.includes('SHARDS_FAILED'));
  assert.ok(res.warnings.includes('RAW_SOURCE_LIMIT_CAPPED_10'));
  assert.ok(res.warnings.includes('CELL_VALUES_TRUNCATED'));
  assert.equal(res.hits[0]._source.empty, undefined);
  assert.equal(res.hits[0]._source.nested, undefined);
  assert.match(res.hits[0]._source.big, /\.\.\.\[TRUNCATED:2000chars\]$/);
  assert.match(res.consoleQuery, /^GET \*hsc\*\/_search\n/);

  await assert.rejects(searchDsl(async () => ({}), { index: 'bad/../index' }), /INVALID_INDEX_PATTERN/);
  await assert.rejects(searchDsl(async () => ({}), { index: 'logs-*', from: '2026-12-22T00:00:00Z' }), /INVALID_RANGE/);
});

test('listIndices uses Kibana API when available and falls back to search_fallback on HTTP 404/403 while rethrowing fatal errors', async () => {
  const apiRes = await listIndices(async path => {
    assert.equal(path, '/s/hsc/internal/index_management/data_streams');
    return { data_streams: [{ name: 'logs-akamai.log-hsc', timestamp_field: { name: '@timestamp' }, indices: [{}, {}] }, { name: 'logs-other', indices: [{}] }] };
  }, { mode: 'data_streams', pattern: '*hsc*', spaceUrl: 'https://db-hsoc.your-domain.example.com/s/hsc' });
  assert.equal(apiRes.source, 'kibana_api');
  assert.deepEqual(apiRes.items, [{ name: 'logs-akamai.log-hsc', timestampField: '@timestamp', indicesCount: 2, status: null }]);

  const fbRes = await listIndices(async (path, opts) => {
    if (!opts) throw Error('elk_HTTP_404');
    return {
      rawResponse: {
        _shards: { total: 2, successful: 2, skipped: 0, failed: 0 },
        hits: { total: { value: 100, relation: 'eq' }, hits: [] },
        aggregations: { by_index: { buckets: [{ key: 'logs-akamai.log-hsc', doc_count: 80 }] } }
      }
    };
  }, { mode: 'indices', pattern: '*hsc*', spaceUrl: 'https://db-hsoc.your-domain.example.com/s/hsc' });
  assert.equal(fbRes.source, 'search_fallback');
  assert.equal(fbRes.fallbackReason, 'elk_HTTP_404');
  assert.deepEqual(fbRes.items, [{ name: 'logs-akamai.log-hsc', docsCount: 80 }]);

  const fieldsRes = await listIndices(async () => ({
    rawResponse: {
      hits: {
        total: { value: 2, relation: 'eq' },
        hits: [
          { _index: 'enrich-hostname', _id: '1', _source: { ip: '10.45.2.82', meta: { owner: 'ops' } } },
          { _index: 'enrich-hostname', _id: '2', _source: { ip: '10.45.2.83', count: 3 } }
        ]
      },
      aggregations: { has_timestamp: { doc_count: 0 } }
    }
  }), { mode: 'fields', pattern: 'enrich-hostname', spaceUrl: 'https://db-hsoc.your-domain.example.com/s/hsc' });
  assert.equal(fieldsRes.hasTimestamp, false);
  assert.equal(fieldsRes.sampledDocs, 2);
  assert.deepEqual(fieldsRes.fields.map(f => f.field), ['count', 'ip', 'meta.owner']);

  await assert.rejects(
    listIndices(async () => { throw Error('EDGE_EXTENSION_LOGIN_REQUIRED'); }, { mode: 'indices', spaceUrl: 'https://db-hsoc.your-domain.example.com/s/hsc' }),
    /EDGE_EXTENSION_LOGIN_REQUIRED/
  );
});

test('discover supports optional time range on timeless view and array values (terms)', async () => {
  const views = { data_view: [{ id: 'enrich', title: 'enrich-hostname' }] };
  const res = await discover(async (path, opts) => {
    if (!opts) return views;
    assert.deepEqual(opts.data.params.body.query.bool.filter, [
      { terms: { 'host.name': ['IIS-01', 'IIS-02'] } }
    ]);
    assert.equal(opts.data.params.body.sort, undefined);
    return { rawResponse: { hits: { total: { value: 2, relation: 'eq' }, hits: [{ _id: '1' }, { _id: '2' }] } } };
  }, { viewId: 'enrich', terms: [{ field: 'host.name', values: ['IIS-01', 'IIS-02'] }], fields: ['host.name'], withMeta: true });
  assert.equal(res.timeField, null);
  assert.equal(res.total, 2);
  assert.equal(res.events.length, 2);

  await assert.rejects(
    discover(async () => views, { viewId: 'enrich', from: '2026-12-22T00:00:00Z', to: '2026-12-22T01:00:00Z', terms: [{ field: 'host.name', value: 'IIS-01' }] }),
    /DATA_VIEW_NO_TIME_FIELD/
  );
});

test('languageSearch esql drops all-null columns, truncates oversized cells, warns when wide, and works without range on timeless view', async () => {
  const views = { data_view: [{ id: 'v', title: 'logs-q.azuread*' }] };
  const cols = Array.from({ length: 28 }, (_, i) => ({ name: 'c' + i, type: 'keyword' }));
  const row = cols.map((_, i) => i === 0 ? 'X'.repeat(1500) : i === 1 ? 'ok' : null);
  const res = await languageSearch(async (path, opts) => {
    if (!opts) return views;
    assert.equal(opts.data.params.filter, undefined);
    return { rawResponse: { columns: cols, values: [row] } };
  }, { lang: 'esql', query: 'FROM logs-q.azuread* | LIMIT 1' });
  assert.equal(res.columns.length, 2);
  assert.equal(res.droppedNullColumns, 26);
  assert.equal(res.truncatedCells, 1);
  assert.ok(res.warnings.includes('WIDE_RESULT_USE_KEEP'));
  assert.ok(res.warnings.includes('CELL_VALUES_TRUNCATED'));
  assert.match(res.rows[0][0], /\[TRUNCATED:1500chars\]$/);
});

test('searchAlertsFiltered filters exact customerTag, merges New+Updated, and auto-paginates without duplicates', async () => {
  const calls = [];
  const res = await searchAlertsFiltered({
    browserSource: 'edge_extension',
    customerTag: 'hsc',
    statuses: ['New', 'Updated'],
    autoPaginate: true,
    limit: 2
  }, async payload => {
    calls.push({ status: payload.status, tag: payload.tag, offset: payload.offset });
    if (payload.status === 'New' && payload.offset === 0) {
      return {
        rows: [
          { _id: 'a1', status: 'New', tags: ['kH=hsc'] },
          { _id: 'a_other', status: 'New', tags: ['kH=hsoc'] }
        ],
        nextOffset: 2
      };
    }
    if (payload.status === 'New' && payload.offset === 2) {
      return {
        rows: [
          { _id: 'a1', status: 'New', tags: ['kH=hsc'] },
          { _id: 'a2', status: 'New', tags: ['kH=HSC'] }
        ],
        nextOffset: null
      };
    }
    return { rows: [{ _id: 'a3', status: 'Updated', tags: ['kH=hsc'] }], nextOffset: null };
  });

  assert.equal(calls.length, 3);
  assert.equal(res.customerTag, 'kH=hsc');
  assert.equal(res.filteredOut, 1);
  assert.deepEqual(res.rows.map(r => r._id), ['a1', 'a2', 'a3']);
  assert.deepEqual(res.statusCounts, { New: 2, Updated: 1 });
});

test('hiveQueryPage applies exact customerTag filter and preserves pagination using rawCount', async () => {
  const prevLoc = globalThis.location, prevDoc = globalThis.document, prevWin = globalThis.window;
  let capturedBody;
  const http = {
    async post(url, body) {
      capturedBody = body;
      return {
        data: [
          { _id: '1', title: 'HSC alert', status: 'New', tags: ['kH=hsc'] },
          { _id: '2', title: 'Tokenized match', status: 'New', tags: ['kH=hsoc'] }
        ],
        headers: name => name === 'x-total' ? '4' : null
      };
    }
  };
  globalThis.location = { origin: 'https://sirpmain.your-domain.example.com' };
  globalThis.document = { querySelector: () => ({}), body: {} };
  globalThis.window = { angular: { element: () => ({ injector: () => ({ get: () => http }) }) } };
  try {
    const out = await hiveQueryPage({ scope: 'alerts_search', customerTag: 'hsc', status: 'New', offset: 0, limit: 2 });
    assert.deepEqual(capturedBody.query._and, [{ status: 'New' }, { tags: 'kH=hsc' }]);
    assert.deepEqual(out.rows.map(r => r._id), ['1']);
    assert.equal(out.nextOffset, 2);
  } finally {
    globalThis.location = prevLoc;
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
  }
});

test('hiveMutation final readback sweep recovers delayed THEHIVE_WRITE_UNCERTAIN commit', async () => {
  const prevLoc = globalThis.location, prevDoc = globalThis.document, prevWin = globalThis.window;
  const dbCase = { _id: 'AaCase9', caseId: '999', owner: 'a-your_name', status: 'Open', title: 'Test', severity: 2, description: '', tags: ['kH=hsc'] };
  let alertGets = 0;
  const http = {
    async get(url) {
      if (url === '/api/case/AaCase9') return { data: dbCase };
      alertGets++;
      // Get 1: pre-check; Get 2-3: attempt 1; Get 4-5: attempt 2; Get 6: end-of-wave sweep (committed!)
      if (alertGets >= 6) return { data: { _id: 'a_unc', status: 'New', case: 'AaCase9', tags: ['kH=hsc'] } };
      return { data: { _id: 'a_unc', status: 'New', tags: ['kH=hsc'] } };
    },
    async post() {
      throw Object.assign(Error('network_drop'), { status: 0 });
    }
  };
  globalThis.location = { origin: 'https://sirpmain.your-domain.example.com', pathname: '/index.html' };
  globalThis.document = { querySelector: () => ({}), body: {} };
  globalThis.window = { angular: { element: () => ({ injector: () => ({ get: () => http }) }) } };
  try {
    const expected = { routeId: 'AaCase9', caseId: '999', customer: 'hsc', owner: 'a-your_name', title: 'Test', description: '', severity: 2, tags: ['kH=hsc'] };
    const res = await hiveMutation({ expected, kind: 'merge_alerts', value: { alertIds: ['a_unc'], concurrency: 1, finalReadbackDelayMs: 500 } });
    assert.equal(res.ok, true);
    assert.equal(res.failed.length, 0);
    assert.equal(res.merged.length, 1);
    assert.equal(res.merged[0].recoveredFrom, 'END_OF_WAVE_READBACK');
    assert.equal(res.merged[0].statusPending, true);
  } finally {
    globalThis.location = prevLoc;
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
  }
});

test('mergeAlertsToCase supports multi-route batch dispatch', async () => {
  const inspect = async ({ caseId, customer }) => ({
    assignee: 'YOUR_THEHIVE_NAME',
    caseRecord: { caseId: String(caseId), routeId: 'r-' + caseId, customer, status: 'Open', severity: 2, owner: 'a-your_name', title: 'Case ' + caseId, description: '', tags: ['kH=' + customer] }
  });
  const send = async job => ({ ok: true, merged: job.value.alertIds.map(alertId => ({ alertId })), skipped: [], failed: [], remaining: [] });
  const out = await mergeAlertsToCase({
    browserSource: 'edge_extension',
    customer: 'hsc',
    mode: 'merge',
    confirm: true,
    routes: [
      { caseId: 101, alertIds: ['a1', 'a2'] },
      { caseId: 102, alertIds: ['a3'] }
    ]
  }, send, inspect);
  assert.equal(out.ok, true);
  assert.equal(out.routesCount, 2);
  assert.deepEqual(out.counts, { requested: 3, merged: 3, skipped: 0, failed: 0, remaining: 0 });
});
