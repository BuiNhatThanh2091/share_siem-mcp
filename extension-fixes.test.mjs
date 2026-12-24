import test from 'node:test';
import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';

const srcPrefix = new URL('./src/', import.meta.url).href;
// Register module hooks in isolated dynamic imports so mocks apply cleanly without cache collisions.
function withMocks(replacements, fn) {
  const hooks = registerHooks({
    load(url, ctx, next) {
      const clean = url.split('?')[0];
      for (const [suffix, source] of Object.entries(replacements)) {
        if (clean.endsWith(suffix)) return {format:'module', shortCircuit:true, source};
      }
      return next(url, ctx);
    },
    resolve(specifier, ctx, next) {
      const resolved = next(specifier, ctx);
      if (resolved.url.startsWith(srcPrefix) && !resolved.url.includes('?')) {
        return {...resolved, url: resolved.url + '?mock=' + globalThis.__mockEpoch};
      }
      return resolved;
    }
  });
  return Promise.resolve().then(fn).finally(() => hooks.deregister());
}
globalThis.__mockEpoch = 0;

test('KQL unquoted exact predicates translate to Elasticsearch term DSL', async () => {
  const {languageSearch} = await import('./src/adapters.mjs');
  const views = {data_view:[{id:'view',title:'logs-*',timeFieldName:'@timestamp'}]};
  const range = {viewId:'view',from:'2026-12-22T02:00:00Z',to:'2026-12-22T10:00:00Z'};
  const result = await languageSearch(async (path, opts) => {
    if (!opts) return views;
    const filters = opts.data.params.body.query.bool.filter;
    assert.deepEqual(filters, [
      {range:{'@timestamp':{gte:range.from,lt:range.to}}},
      {term:{'data_stream.namespace':'familymart'}},
      {term:{'event.code':'4740'}}
    ]);
    return {rawResponse:{hits:{hits:[{_id:'1'}]}}};
  }, {...range, lang:'kql', query:'data_stream.namespace: familymart and event.code: 4740'});
  assert.equal(result.events.length, 1);
  assert.equal(result.truncated, false);
});

test('KQL unknown query [kql] error surfaces as ELASTIC_KQL_UNSUPPORTED with details', async () => {
  const {languageSearch} = await import('./src/adapters.mjs');
  const {explainToolError} = await import('./src/tool-errors.mjs');
  const views = {data_view:[{id:'view',title:'logs-*',timeFieldName:'@timestamp'}]};
  const range = {viewId:'view',from:'2026-12-22T02:00:00Z',to:'2026-12-22T10:00:00Z'};
  await assert.rejects(
    languageSearch(async (path, opts) => {
      if (!opts) return views;
      throw Object.assign(Error('elk_HTTP_400'), {
        details:{status:400, reason:'kql_unsupported', serverMessage:'unknown query [kql]'}
      });
    }, {...range, lang:'kql', query:'host.name: "a" and not process.name: "b"'}),
    error => {
      assert.equal(error.message, 'ELASTIC_KQL_UNSUPPORTED');
      assert.match(explainToolError(error.message, error.details).reason, /\[kql\]/i);
      return true;
    }
  );
});

test('thresholdEvents accepts logs-*-<namespace> parent index', async () => {
  const {elastic} = await import('./src/adapters.mjs');
  const spaceUrl = 'https://db-hsoc.your-domain.example.com/s/familymart';
  const alert = {
    _id:'a1',
    _source:{
      '@timestamp':'2026-12-22T05:00:00Z',
      'kibana.alert.original_time':'2026-12-22T05:00:00Z',
      'kibana.alert.ancestors':[{type:'event', id:'synthetic', index:'logs-*-familymart'}],
      'kibana.alert.threshold_result':{from:'2026-12-22T04:55:00Z', count:1, terms:[{field:'user.target.name', value:'bob'}]},
      'kibana.alert.rule.parameters.query':'data_stream.namespace: familymart and event.code: 4740'
    }
  };
  const result = await elastic(async (path, opts) => {
    assert.equal(path.startsWith('/s/familymart/internal/search/es'), true);
    if (opts.data.params.index.startsWith('.alerts-')) {
      return {rawResponse:{hits:{hits:[alert]}}};
    }
    assert.equal(opts.data.params.index, 'logs-*-familymart');
    return {rawResponse:{hits:{total:{value:1,relation:'eq'}, hits:[{_id:'ev1', _source:{'event.code':'4740'}}]}}};
  }, {operation:'trace', id:'a1', spaceUrl, limit:10});
  assert.equal(result.linkType, 'THRESHOLD_CANDIDATES');
  assert.equal(result.contextTotal, 1);
  assert.equal(result.warning, 'THRESHOLD_CANDIDATES');
});

test('tool-errors explains api_version_required, kql_unsupported and fallbackReason', async () => {
  const {explainToolError} = await import('./src/tool-errors.mjs');
  const {readdirSync, readFileSync} = await import('node:fs');
  assert.match(explainToolError('elk_HTTP_400', {status:400, reason:'api_version_required'}).reason, /elastic-api-version/);
  assert.match(explainToolError('elk_HTTP_400', {status:400, reason:'kql_unsupported'}).reason, /\[kql\]/i);
  const withFallback = explainToolError('elk_HTTP_400', {status:400, reason:'origin_rejected', fallback:'TAB_HTTP_400', fallbackReason:'xsrf'});
  assert.equal(withFallback.fallback, 'TAB_HTTP_400');
  assert.equal(withFallback.fallbackReason, 'xsrf');
  assert.ok(withFallback.action);
  const wrapped = explainToolError('THEHIVE_READ_EDGE_EXTENSION_RESULT_TOO_LARGE');
  assert.match(wrapped.reason, /8MB/);
  assert.match(wrapped.action, /limit/);

  const files = [
    ...readdirSync('./src').filter(f => f.endsWith('.mjs')).map(f => './src/' + f),
    ...readdirSync('./edge-extension').filter(f => /\.(js|mjs)$/.test(f)).map(f => './edge-extension/' + f)
  ];
  const codes = new Set();
  for (const f of files) {
    for (const m of readFileSync(f, 'utf8').matchAll(/Error\(\s*'([A-Z][A-Z0-9_]{3,})'\s*\)/g)) codes.add(m[1]);
  }
  assert.ok(codes.size > 200);
  for (const code of codes) {
    const explained = explainToolError(code);
    assert.ok(explained.reason && !explained.reason.startsWith('Lỗi không nằm trong danh sách mô tả riêng'), code);
    assert.ok(explained.action, code);
  }
});

test('clusterTrace rethrows fatal Edge Extension auth/reload errors instead of swallowing them', async () => {
  const {clusterTrace} = await import('./src/cluster-trace.mjs');
  for (const code of ['EDGE_EXTENSION_LOGIN_REQUIRED', 'EDGE_EXTENSION_ELASTIC_API_RELOAD_REQUIRED', 'EDGE_EXTENSION_SITE_PERMISSION_REQUIRED']) {
    const w = {id:'w1', tenant:'t', spaceUrl:'https://db-hsoc.your-domain.example.com/s/familymart', minutes:15, eventLimit:10};
    const row = {id:'r1', parent:{id:'ev1', index:'logs-winlog-familymart'}};
    await assert.rejects(
      clusterTrace(async () => { throw Error(code); }, w, [row], true),
      error => error.message === code
    );
  }
});

test('extensionSource fallback uses requestContext same-origin tab and preserves login/HTTP reasons', async () => {
  globalThis.__mockEpoch++;
  let mode = 'recover';
  const tabCalls = [];
  globalThis.mockBridgeForFallback = async job => {
    if (job.operation === 'elastic_api') {
      return {status:400, reason:'origin_rejected', type:'security_exception', serverMessage:'origin denied'};
    }
    if (job.operation === 'tabs') {
      tabCalls.push(job.requestContext);
      return [
        {id:1, url:'not-a-valid-url', active:false, discarded:false, frozen:false},
        {id:2, url:'https://db-hsoc.your-domain.example.com/s/wse/app/discover', active:false, discarded:false, frozen:false}
      ];
    }
    if (job.operation === 'request') {
      assert.equal(job.tabId, 2);
      if (mode === 'recover') return {status:200, data:{hits:{hits:[]}}};
      if (mode === 'login') return {status:0, loginRequired:true};
      return {status:400, reason:'xsrf', serverMessage:'missing xsrf'};
    }
    throw Error('UNEXPECTED_' + job.operation);
  };
  await withMocks({
    '/extension-bridge.mjs': 'export const extensionCommand = globalThis.mockBridgeForFallback'
  }, async () => {
    const {extensionSource} = await import('./src/extension-source.mjs?epoch=' + globalThis.__mockEpoch);
    const call = await extensionSource('elastic', 'https://db-hsoc.your-domain.example.com/s/familymart');

    mode = 'recover';
    assert.deepEqual(await call('/s/familymart/internal/search/es', {method:'POST', data:{}}), {hits:{hits:[]}});

    mode = 'login';
    await assert.rejects(call('/s/familymart/internal/search/es', {method:'POST', data:{}}), err => {
      assert.equal(err.message, 'elk_HTTP_400');
      assert.equal(err.details.fallback, 'TAB_LOGIN_REQUIRED');
      return true;
    });

    mode = 'http';
    await assert.rejects(call('/s/familymart/internal/search/es', {method:'POST', data:{}}), err => {
      assert.equal(err.message, 'elk_HTTP_400');
      assert.equal(err.details.fallback, 'TAB_HTTP_400');
      assert.equal(err.details.fallbackReason, 'xsrf');
      return true;
    });

    assert.deepEqual(await call.alertTabs(), []);
    assert.deepEqual(tabCalls, [true, true, true, undefined]);
  });
  delete globalThis.mockBridgeForFallback;
});

test('extensionSource falls back to open Kibana tab on EDGE_EXTENSION_FETCH_FAILED and reuses tab mode', async () => {
  globalThis.__mockEpoch++;
  const ops = [];
  let tabResponse = {status:200, data:{data_view:[{id:'dv1'}]}};
  globalThis.mockBridgeForTlsFallback = async job => {
    ops.push(job.operation + ':' + (job.path ?? ''));
    if (job.operation === 'elastic_api') {
      throw Object.assign(Error('EDGE_EXTENSION_FETCH_FAILED'), {details:{lastStage:'worker_http_fetch'}});
    }
    if (job.operation === 'tabs') {
      return [
        {id:10, url:'https://localhost:5601/app/home', active:false, discarded:false, frozen:false},
        {id:11, url:'https://localhost:5601/app/discover', active:true, discarded:false, frozen:false}
      ];
    }
    if (job.operation === 'request') {
      assert.equal(job.tabId, 11);
      return tabResponse;
    }
    throw Error('UNEXPECTED_' + job.operation);
  };
  await withMocks({
    '/extension-bridge.mjs': 'export const extensionCommand = globalThis.mockBridgeForTlsFallback'
  }, async () => {
    const {extensionSource} = await import('./src/extension-source.mjs?epoch=' + globalThis.__mockEpoch);
    const call = await extensionSource('elastic', 'https://localhost:5601');

    // index_management stays on elastic_api so listIndices can fall back cleanly to /internal/search/es.
    await assert.rejects(call('/internal/index_management/indices'), err => {
      assert.equal(err.message, 'EDGE_EXTENSION_FETCH_FAILED');
      return true;
    });

    // data_views falls back to the active Kibana tab and enables preferTab for subsequent reads.
    assert.deepEqual(await call('/api/data_views'), {data_view:[{id:'dv1'}]});

    // Subsequent search skips elastic_api and goes straight to the open tab.
    tabResponse = {status:200, data:{rawResponse:{hits:{hits:[]}}}};
    assert.deepEqual(await call('/internal/search/es', {method:'POST', data:{}}), {rawResponse:{hits:{hits:[]}}});

    // Tab HTTP/login errors surface directly instead of masking as EDGE_EXTENSION_FETCH_FAILED.
    tabResponse = {status:401, loginRequired:true};
    await assert.rejects(call('/internal/search/es', {method:'POST', data:{}}), err => {
      assert.equal(err.message, 'EDGE_EXTENSION_LOGIN_REQUIRED');
      return true;
    });

    assert.deepEqual(ops, [
      'elastic_api:/internal/index_management/indices',
      'elastic_api:/api/data_views',
      'tabs:',
      'request:/api/data_views',
      'tabs:',
      'request:/internal/search/es',
      'tabs:',
      'request:/internal/search/es'
    ]);
  });
  delete globalThis.mockBridgeForTlsFallback;
});

test('investigate KQL followup passes target spaceUrl instead of defaulting to BMS', async () => {
  globalThis.__mockEpoch++;
  const spaceUrl = 'https://db-hsoc.your-domain.example.com/s/familymart';
  let capturedSpace;
  globalThis.mockInvestigateDeps = {
    spaces: async () => [spaceUrl],
    connect: async () => ({call: async () => ({}), close: async () => {}}),
    languageSearch: async (call, args) => {
      capturedSpace = args.spaceUrl;
      return {events:[{_id:'e1', _source:{'@timestamp':'2026-12-22T05:00:00Z', 'host.name':'HOST1'}}], truncated:false};
    },
    elastic: async () => ({
      alert:{_id:'alert1', _source:{'@timestamp':'2026-12-22T05:00:00Z', 'host.name':'HOST1'}},
      events:[], state:'NO_EVENT_ANCESTOR'
    }),
    eventParents: () => []
  };
  await withMocks({
    '/src/remote.mjs': 'export const spaces = globalThis.mockInvestigateDeps.spaces; export const activeSpace = () => null; export const remote = () => { throw Error("UNEXPECTED_CDP"); };',
    '/src/adapters.mjs': 'export const {connect, elastic, languageSearch, eventParents} = globalThis.mockInvestigateDeps; export const qradar = () => { throw Error("UNEXPECTED_QR"); };'
  }, async () => {
    const {investigate} = await import('./src/investigate.mjs?epoch=' + globalThis.__mockEpoch);
    const out = await investigate('familymart', {alertId:'alert1', source:'elastic'}, {browserSource:'edge_extension', viewId:'v1', query:'host.name: HOST1'});
    assert.equal(out.spaceUrl, spaceUrl);
    assert.equal(capturedSpace, spaceUrl);
    assert.equal(out.events.length, 1);
  });
  delete globalThis.mockInvestigateDeps;
});

test('verifySiem deepQR propagates browserSource and qradarOrigin to ariel', async () => {
  globalThis.__mockEpoch++;
  let seen;
  globalThis.mockVerifyAriel = async args => {
    seen = args;
    return {rows:[{event_name:'test', payload:'cmd.exe'}], total:1, truncated:false};
  };
  await withMocks({
    '/src/ariel.mjs': 'export const ariel = globalThis.mockVerifyAriel'
  }, async () => {
    const {verifySiem} = await import('./src/verify-siem.mjs?epoch=' + globalThis.__mockEpoch);
    const w = {
      id:'w-qr', platform:'qradar', tenant:'vdsc', browserSource:'edge_extension',
      qradarOrigin:'https://qradar-vdsc.your-domain.example.com', minutes:30, eventLimit:10, items:[]
    };
    const row = {id:'12345', state:'review'};
    w.items.push(row);
    const evidence = {
      id:'12345', endTime:Date.parse('2026-12-22T05:00:00Z'),
      events:[{event_name:'PowerShell Encoded Command', payload:'powershell -enc AAA'}]
    };
    const store = {
      read: key => key[0] === 'siem-evidence' ? evidence : null,
      save: () => {}
    };
    await verifySiem(w, [row], async fn => fn(null), store);
    assert.equal(seen?.browserSource, 'edge_extension');
    assert.equal(seen?.qradarOrigin, 'https://qradar-vdsc.your-domain.example.com');
  });
  delete globalThis.mockVerifyAriel;
});

test('mergeAlertsToCase uses single batched preview_alerts, waves with remaining continuation, and survives description/tags drift', async () => {
  const {mergeAlertsToCase} = await import('./src/cases.mjs');
  let inspectCount = 0;
  const inspect = async () => {
    inspectCount++;
    return {
      assignee:'YOUR_THEHIVE_NAME',
      caseRecord:{
        caseId:'171262', routeId:'AaKhFtyQ', customer:'hsc', status:'Open', severity:2, owner:'a-your_name',
        title:'[PHP2Shell-01]', description:inspectCount > 1 ? 'Merged with alert #a1' : '',
        tags:inspectCount > 1 ? ['kH=hsc','ExtraTag'] : ['kH=hsc']
      }
    };
  };
  const ids = ['a1','a2','a3','a4'];
  const sent = [];
  let wave = 0;
  const send = async job => {
    sent.push(job);
    if (job.kind === 'preview_alerts') {
      return {ok:true, ready:[{alertId:'a1'}], skipped:[{alertId:'a2', reason:'ALREADY_LINKED_OTHER_CASE'}]};
    }
    wave++;
    if (wave === 1) {
      return {ok:true, merged:[{alertId:'a1'}], skipped:[{alertId:'a2', reason:'STATUS_Imported'}], failed:[], remaining:['a3','a4']};
    }
    return {ok:true, merged:[{alertId:'a3'},{alertId:'a4'}], skipped:[], failed:[], remaining:[]};
  };
  const preview = await mergeAlertsToCase({
    browserSource:'edge_extension', caseId:171262, customer:'hsc', alertIds:ids, mode:'preview'
  }, send, inspect);
  assert.equal(sent.length, 1);
  assert.equal(sent[0].kind, 'preview_alerts');
  assert.equal(sent[0].value.readConcurrency, 8);
  assert.deepEqual(preview.ready.map(x => x.alertId), ['a1']);
  assert.equal(preview.skipped.length, 1);

  await assert.rejects(
    mergeAlertsToCase({browserSource:'edge_extension', caseId:171262, customer:'hsc', alertIds:ids, mode:'merge'}, send, inspect),
    /MERGE_CONFIRM_REQUIRED/
  );
  const res = await mergeAlertsToCase({
    browserSource:'edge_extension', caseId:171262, customer:'hsc', alertIds:ids, mode:'merge', confirm:true, concurrency:6
  }, send, inspect);
  assert.equal(res.ok, true);
  assert.equal(res.waves, 2);
  assert.equal(res.concurrency, 6);
  assert.deepEqual(res.counts, {requested:4, merged:3, skipped:1, failed:0, remaining:0});
  assert.deepEqual(res.merged.map(x => x.alertId), ['a1','a3','a4']);
  assert.equal(sent[1].expected.severity, 2);
  assert.deepEqual(sent[2].value.alertIds, ['a3','a4']);
});

test('hiveMutation bulk merge runs parallel preview/merge, allows description drift, handles Updated and lagging status sync', async () => {
  const {hiveMutation} = await import('./edge-extension/hiveMutation.mjs');
  const prevLoc = globalThis.location, prevDoc = globalThis.document, prevWin = globalThis.window;
  const dbCase = {_id:'AaCase1', caseId:'168115', owner:'a-your_name', status:'Open', title:'HSC Case', severity:2, description:'CHANGED_BY_THEHIVE', tags:['kH=hsc','NewTag']};
  const dbAlerts = {
    a_new:{_id:'a_new', status:'New', severity:1, sourceRef:'s1', title:'t1', tags:['kH=hsc']},
    a_upd:{_id:'a_upd', status:'Updated', severity:3, sourceRef:'s2', title:'t2', tags:['kH=hsc']},
    a_lag:{_id:'a_lag', status:'New', severity:2, sourceRef:'s3', title:'t3', tags:['kH=hsc']},
    a_soar:{_id:'a_soar', status:'New', severity:2, sourceRef:'s4', title:'t4', tags:['kH=hsc']},
    a_other_kh:{_id:'a_other_kh', status:'New', severity:2, sourceRef:'s5', title:'t5', tags:['kH=ssd']},
    a_noibo:{_id:'a_noibo', status:'New', severity:2, sourceRef:'s6', title:'t6', tags:['kH=hsc','noibo']}
  };
  let attempts = 0;
  let patchedDesc;
  const http = {
    async get(url) {
      if (url === '/api/case/AaCase1') return {data:dbCase};
      const id = url.slice('/api/alert/'.length);
      return {data:{...dbAlerts[id]}};
    },
    async patch(url, body) {
      if (url === '/api/case/AaCase1' && 'description' in body) {
        patchedDesc = body.description;
        dbCase.description = body.description;
      }
      return {data:dbCase};
    },
    async post(url) {
      const id = url.split('/')[3];
      if (id === 'a_soar') {
        dbAlerts[id].case = 'AaSoarCase';
        dbAlerts[id].status = 'Imported';
        throw Object.assign(Error('conflict'), {status:409});
      }
      if (id === 'a_new' && attempts++ === 0) {
        throw Object.assign(Error('temp'), {status:503});
      }
      dbAlerts[id].case = 'AaCase1';
      dbAlerts[id].status = id === 'a_lag' ? 'New' : 'Imported';
      return {data:{ok:true}};
    }
  };
  globalThis.location = {origin:'https://sirpmain.your-domain.example.com', pathname:'/index.html'};
  globalThis.document = {querySelector:() => ({}), body:{}};
  globalThis.window = {angular:{element:() => ({injector:() => ({get:() => http})})}};
  try {
    const expected = {routeId:'AaCase1', caseId:'168115', customer:'hsc', owner:'a-your_name', title:'HSC Case', description:'OLD_DESC', severity:2, tags:['kH=hsc']};
    const preview = await hiveMutation({expected, kind:'preview_alerts', value:{alertIds:Object.keys(dbAlerts), readConcurrency:8}});
    assert.equal(preview.ok, true);
    assert.equal(preview.ready.length, 4);
    assert.equal(preview.skipped.length, 2);

    const res = await hiveMutation({expected, kind:'merge_alerts', value:{alertIds:Object.keys(dbAlerts), concurrency:4}});
    assert.equal(res.ok, true);
    assert.deepEqual(res.merged.map(x => x.alertId).sort(), ['a_lag','a_new','a_upd']);
    assert.equal(res.merged.find(x => x.alertId === 'a_lag')?.statusPending, true);
    assert.equal(res.skipped.find(x => x.alertId === 'a_soar')?.reason, 'ALREADY_LINKED_OTHER_CASE');
    assert.equal(res.skipped.find(x => x.alertId === 'a_other_kh')?.reason, 'CUSTOMER_MISMATCH');
    assert.equal(res.skipped.find(x => x.alertId === 'a_noibo')?.reason, 'ALERT_HAS_NOIBO_TAG');
    assert.equal(res.failed.length, 0);
    assert.equal(res.remaining.length, 0);
    assert.equal(patchedDesc, undefined);
    dbAlerts.a_clear = {_id:'a_clear', status:'New', severity:2, sourceRef:'s7', title:'t7', tags:['kH=hsc']};
    const cleared = await hiveMutation({expected, kind:'merge_alerts', value:{alertIds:['a_clear'], concurrency:4, clearDescription:true}});
    assert.equal(cleared.ok, true);
    assert.equal(patchedDesc, '');
    assert.equal(cleared.descriptionCleared, true);
    dbCase.description = 'STALE_DESC';
    const forced = await hiveMutation({expected, kind:'merge_alerts', value:{alertIds:['a_clear'], concurrency:4, clearDescription:true, forceClearDescription:true}});
    assert.equal(forced.ok, true);
    assert.equal(forced.merged.length, 0);
    assert.equal(forced.descriptionCleared, true);
    assert.equal(dbCase.description, '');
  } finally {
    globalThis.location = prevLoc;
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
  }
});
