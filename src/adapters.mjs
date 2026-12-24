import {explainToolError} from './tool-errors.mjs';
import {webOpenInventory} from './qr-inventory.mjs';
import { request } from 'playwright';
import { setTimeout as wait } from 'node:timers/promises';
import { sites, cookies } from './session.mjs';
import { remote } from './remote.mjs';

import {extensionSource} from './extension-source.mjs';
export async function connect(site,spaceUrl,browserSource,qradarOrigin) {
  if(browserSource==='edge_extension') {
    const target=site==='elk'?spaceUrl:qradarOrigin;
    if(!target)throw Error('EDGE_EXTENSION_TARGET_REQUIRED');
    const call=await extensionSource(site==='elk'?'elastic':'qradar',target);
    return {call,recentEvents:call.recentEvents,close:async()=>{}};
  }
  if(site==='elk'&&spaceUrl)return remote(site,spaceUrl);
  const origin = new URL(sites[site]).origin;
  const token = site === 'qr' ? process.env.QRADAR_SEC : process.env.ELASTIC_API_KEY;
  if (!token && process.env.SIEM_USE_PROFILE === '1') return remote(site);
  const headers = { Accept: 'application/json' };
  if (site === 'qr' && token) headers.SEC = token;
  if (site === 'elk') {
    headers['kbn-xsrf'] = 'siem-mcp';
    if (token) headers.Authorization = 'ApiKey ' + token;
  }
  const context = await request.newContext({
    extraHTTPHeaders: headers,
    storageState: token ? undefined : { cookies: cookies(), origins: [] }
  });
  async function call(path, options = {}) {
    const {includeRange, ...requestOptions} = options;
    const response = await context.fetch(origin + path, { ...requestOptions, maxRedirects: 0, timeout: 25000 });
    const status = response.status();
    if (status === 401 || (status >= 300 && status < 400)) throw Error('LOGIN_REQUIRED');
    if (!response.ok()) throw Error(site + '_HTTP_' + status);
    if (!response.headers()['content-type']?.includes('json')) throw Error('EXPECTED_JSON_CHECK_LOGIN');
    if (includeRange) return {rows:await response.json(),range:response.headers()['content-range']};
    return response.json();
  }
  return { call, close: () => context.dispose() };
}

async function offenseInventory(call, {
  from, to, timeField = 'start_time', status = 'all', cursor = 0, limit = 50
}) {
  const start = Date.parse(from);
  const end = Date.parse(to);
  if (!(start < end)) throw Error('QRADAR_TIME_RANGE_REQUIRED');
  const conditions = [timeField+' >= '+start, timeField+' < '+end];
  if (status !== 'all') conditions.push('status="'+status.toUpperCase()+'"');
  const {rows,range} = await call('/api/siem/offenses', {
    params:{filter:conditions.join(' and '),sort:'+id'},
    headers:{Range:'items='+cursor+'-'+(cursor+limit-1)},
    includeRange:true
  });
  if (!Array.isArray(rows)) throw Error('QRADAR_INVENTORY_FORMAT');
  if (rows.length > limit) throw Error('QRADAR_RANGE_MISMATCH');
  const bounds = range?.match(/(\d+)-(\d+)\/(\d+|\*)$/);
  if (bounds && Number(bounds[1]) !== cursor) throw Error('QRADAR_RANGE_MISMATCH');
  const total = bounds && bounds[3] !== '*' ? Number(bounds[3]) : null;
  const next = cursor + rows.length;
  const more = total === null ? rows.length === limit : next < total;
  const offenses = rows.filter(row => row[timeField] >= start && row[timeField] < end &&
    (status === 'all' || row.status === status.toUpperCase()));
  return {source:'QRadar /api/siem/offenses',from,to,timeField,status,cursor,total,offenses,
    more,nextCursor:more && rows.length ? next : null,
    excluded:rows.length-offenses.length,rangeVerified:Boolean(bounds)};
}

export async function qradar(call, args) {
  if (args.operation === 'inventory') {
    const status=args.status??'all';
    const timeField=args.timeField??'start_time';
    const webSupported=(timeField==='start_time'&&['open','closed'].includes(status))||
      (timeField==='close_time'&&status==='closed');
    if(call.qrOpenPage&&webSupported)return webOpenInventory(call,args);
    if(args.cursor&&webSupported&&call.openSnapshot)return webOpenInventory(call,args);
    try {return await offenseInventory(call,args)}
    catch(error){
      if(!webSupported||error.message!=='qr_HTTP_403')throw error;
      return webOpenInventory(call,args);
    }
  }
  const {operation,id,limit=20,minutes=60} = args;
  const headers = {Range: 'items=0-' + (limit - 1)};
  if (operation === 'offenses') return call('/api/siem/offenses', {headers, params:{filter:'status="OPEN"',sort:'-last_updated_time'}});
  if (!Number.isSafeInteger(id) || id <= 0) throw Error('OFFENSE_ID_REQUIRED');
  if(call.recentEvents)return call.recentEvents(id,limit);
  const offense = await call('/api/siem/offenses/' + id);
  if (operation === 'offense') return offense;
  if (Number(offense.id) !== id || !Number.isSafeInteger(offense.last_updated_time)) throw Error('OFFENSE_METADATA_INVALID');
  const end = offense.last_updated_time + 60000;
  const start = end - minutes * 60000;
  const query = 'SELECT starttime, QIDNAME(qid) AS event_name, sourceip, destinationip, destinationport, LOGSOURCENAME(logsourceid) AS log_source FROM events WHERE INOFFENSE(' + id + ') ORDER BY starttime DESC LIMIT ' + limit + ' START ' + start + ' STOP ' + end;
  const base = '/api/ariel/searches';
  const job = await call(base, {method:'POST',params:{query_expression:query}});
  if (!/^[a-z0-9-]+$/i.test(job.search_id || '')) throw Error('NO_SEARCH_ID');
  const path = base + '/' + job.search_id;
  const deadline = Date.now() + 60000;
  while (Date.now() < deadline) {
    const {status} = await call(path);
    if (status === 'COMPLETED') return {id,start,end,offense,status,searchId:job.search_id, ...await call(path + '/results',{headers})};
    if (!['WAIT','EXECUTE','SORTING','QUEUED','RUNNING'].includes(status)) throw Error('ARIEL_FAILED');
    await wait(1200);
  }
  throw Error('ARIEL_TIMEOUT');
}

function spacePath(spaceUrl) {
  return new URL(spaceUrl || 'https://bms.your-domain.example.com/s/bms').pathname.replace(/\/$/,'');
}

function alertIndex(spaceUrl) {
  return '.alerts-security.alerts-' + (spacePath(spaceUrl).split('/').filter(Boolean).at(-1) ?? 'default');
}

async function dataView(call, spaceUrl, viewId, knownViews) {
  const prefix = spacePath(spaceUrl);
  const views = knownViews??await call(prefix + '/api/data_views');
  const view = viewId ? views.data_view.find(v => v.id === viewId)??views.data_view.find(v=>v.title===viewId)
    : views.data_view.find(v=>v.title==='logs-*')??views.data_view.find(v=>v.title==='logs*');
  if (!view?.title) throw Error('INVALID_DATA_VIEW');
  let timeField = view.timeFieldName;
  if (!timeField) {
    try {
      const detail = await call(prefix + '/api/data_views/data_view/' + encodeURIComponent(view.id));
      timeField = detail.data_view?.timeFieldName;
    } catch (error) {
      if (!['elk_HTTP_404','elk_HTTP_403'].includes(error.message)) throw error;
    }
  }
  return {...view, timeField:timeField || null};
}

const FATAL_EXT_ERRORS = new Set([
  'EDGE_EXTENSION_LOGIN_REQUIRED',
  'EDGE_EXTENSION_ELASTIC_API_RELOAD_REQUIRED',
  'EDGE_EXTENSION_SITE_PERMISSION_REQUIRED',
  'EDGE_EXTENSION_NOT_CONNECTED',
  'LOGIN_REQUIRED'
]);

function truncateValue(value, maxChars, state) {
  if (!maxChars || maxChars <= 0) return value;
  if (typeof value === 'string') {
    if (value.length <= maxChars) return value;
    state.truncated++;
    return value.slice(0, maxChars) + `...[TRUNCATED:${value.length}chars]`;
  }
  if (Array.isArray(value)) return value.map(item => truncateValue(item, maxChars, state));
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = truncateValue(v, maxChars, state);
    return out;
  }
  return value;
}

function compactSource(source, {excludeNulls = true, maxChars = 1200}, state) {
  if (!source || typeof source !== 'object') return source;
  const out = {};
  for (const [k, v] of Object.entries(source)) {
    if (excludeNulls && (v === null || v === undefined)) {
      state.droppedNulls++;
      continue;
    }
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      const nested = compactSource(v, {excludeNulls, maxChars}, state);
      if (excludeNulls && Object.keys(nested).length === 0) continue;
      out[k] = nested;
    } else {
      out[k] = truncateValue(v, maxChars, state);
    }
  }
  return out;
}

function validateIndexPattern(expression) {
  const parts = String(expression ?? '').split(',').map(p => p.trim()).filter(Boolean);
  if (!parts.length || !parts.every(p => /^[\w.*-]+$/.test(p) && !p.includes('..') && !p.startsWith('-'))) {
    throw Error('INVALID_INDEX_PATTERN');
  }
  return [...new Set(parts)].join(',');
}

function globToRegex(pattern) {
  const escaped = String(pattern || '*').replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
  return new RegExp('^' + escaped + '$', 'i');
}

function flattenFieldTypes(obj, prefix = '', map = new Map()) {
  if (!obj || typeof obj !== 'object') return map;
  for (const [key, value] of Object.entries(obj)) {
    const full = prefix ? prefix + '.' + key : key;
    if (value === null || value === undefined) continue;
    if (Array.isArray(value)) {
      const types = map.get(full) ?? new Set();
      types.add('array');
      map.set(full, types);
      const firstObj = value.find(item => item && typeof item === 'object' && !Array.isArray(item));
      if (firstObj) flattenFieldTypes(firstObj, full, map);
    } else if (typeof value === 'object') {
      flattenFieldTypes(value, full, map);
    } else {
      const types = map.get(full) ?? new Set();
      types.add(typeof value);
      map.set(full, types);
    }
  }
  return map;
}

function normalizeShards(shards) {
  if (!shards || typeof shards !== 'object') return null;
  return {
    total: shards.total ?? 0,
    successful: shards.successful ?? 0,
    skipped: shards.skipped ?? 0,
    failed: shards.failed ?? 0,
    ...(Array.isArray(shards.failures) && shards.failures.length
      ? {failures: shards.failures.slice(0, 5).map(f => ({
          index: f.index, shard: f.shard, reason: f.reason?.type ?? f.reason?.reason ?? f.reason
        }))}
      : {})
  };
}

function formatConsoleQuery(index, body) {
  return `GET ${index}/_search\n${JSON.stringify(body, null, 2)}`;
}

export async function search(call, index, body, withTotal = false, spaceUrl) {
  const prefix = spacePath(spaceUrl);
  if (!withTotal && body.track_total_hits === undefined) body = {...body,track_total_hits:false};
  const response = await call(prefix + '/internal/search/es', {method:'POST', data:{params:{index,body}}});
  const raw = response.rawResponse ?? response;
  if (response.isRunning || response.isPartial || raw.timed_out || raw._shards?.failed || !Array.isArray(raw.hits?.hits)) throw Error('ELASTIC_INCOMPLETE');
  if(body.aggs && withTotal)return {...raw.hits,aggregations:raw.aggregations};
  return withTotal ? raw.hits : raw.hits.hits;
}
const fields = ['@timestamp','source.ip','destination.ip','source.port','destination.port','host.name','user.name'];
export const linkFields = ['event.id','http.request.id','trace.id','sophos_central.event.id','url.path','reqPath','reqHost','cliIP','sophos_central.event.type'];
export const eventFields = ['user.target.name','winlog.event_data.TargetUserName','winlog.event_data.SubjectUserName','winlog.event_data.CallerComputerName','winlog.event_data.IpAddress','winlog.event_data.LogonType','winlog.logon.type','url.query','process.executable','process.parent.executable','source.ip','host.name',...fields,...linkFields,'event.action','event.outcome','event.code','event.dataset',
  'process.name','process.parent.name','process.command_line','process.parent.command_line',
  'process.entity_id','process.parent.entity_id','process.hash.sha256','file.hash.sha256','process.code_signature.trusted','url.original','event.category','url.path','url.domain','http.request.method',
  'http.response.status_code','rule.name','file.path','dns.question.name','network.protocol',
  'user_agent.original','cliIP','reqPath','reqHost','statusCode','errorCode','akamai.siem.rule_actions',
  'sophos_central.event.type','winlog.event_data.TaskName'];

export function eventIndex(expression) {
  const parts = String(expression ?? '').split(',').map(part => part.trim());
  if (!parts.every(part => /^(?:\.ds-)?(?:logs|filebeat|winlogbeat|auditbeat|akamai\.raw)-[\w.-]+\*?$/.test(part))) {
    throw Error('INVALID_EVENT_INDEX');
  }
  return [...new Set(parts)].sort().join(',');
}

export async function originalsById(call,index,ids,spaceUrl) {
  const values = [...new Set(ids)];
  const target = eventIndex(index);
  const body = {
    size:values.length+1,track_total_hits:true,query:{ids:{values}},_source:eventFields
  };
  const result = new Map();
  async function collect(pattern) {
    const hits = await search(call,pattern,body,true,spaceUrl);
    const total = hits.total?.value ?? hits.total;
    if (total > hits.hits.length || hits.total?.relation === 'gte') throw Error('AMBIGUOUS_EVENT_INDEX');
    for (const doc of hits.hits) {
      const previous=result.get(doc._id);
      if (previous && previous._index && previous._index===doc._index) continue;
      result.set(doc._id,result.has(doc._id) ? null : doc);
    }
  }
  try {
    await collect(target);
  } catch(error) {
    if (!target.includes(',') || !['elk_HTTP_400','elk_HTTP_404','ELASTIC_INCOMPLETE'].includes(error.message)) throw error;
    for (const part of target.split(',')) {
      try { await collect(part); }
      catch (failure) {
        if (!['elk_HTTP_400','elk_HTTP_404','ELASTIC_INCOMPLETE'].includes(failure.message)) throw failure;
        result.partial=true;
      }
    }
  }
  return result;
}
async function alertInventory(call, {spaceUrl, from, to, status = 'all', cursor, limit = 50, view}) {
  if (!spaceUrl || !from || !to || Date.parse(from) >= Date.parse(to)) throw Error('ELASTIC_SPACE_AND_RANGE_REQUIRED');
  const index = alertIndex(spaceUrl);
  const filter = [{range:{'@timestamp':{gte:new Date(from).toISOString(),lt:new Date(to).toISOString()}}}];
  if (status !== 'all') filter.push({term:{'kibana.alert.workflow_status':status}});
  const page = await search(call,index,{
    size:limit+1,track_total_hits:true,query:view?.query??{bool:{filter}},
    ...(view?.runtime?{runtime_mappings:view.runtime}:{}),
    sort:[{'@timestamp':'asc'},{'kibana.alert.uuid':{order:'asc',unmapped_type:'keyword'}}],
    ...(cursor ? {search_after:cursor} : {}),
    _source:[...fields,...linkFields,'kibana.alert.threshold_result','kibana.alert.ancestors','kibana.alert.uuid','kibana.alert.original_time','kibana.alert.rule.name',
      'kibana.alert.workflow_status','kibana.alert.workflow_reason','kibana.alert.workflow_assignee_ids',
      'kibana.alert.workflow_status_updated_at','kibana.alert.severity','kibana.alert.risk_score']
  },true,spaceUrl);
  const alerts = page.hits.slice(0,limit);
  const more = page.hits.length > limit;
  const sort = alerts.at(-1)?.sort;
  const hasCursor = sort?.length === 2 && sort[1] != null;
  return {spaceUrl,from,to,status,index,total:page.total?.value ?? page.total,
    alerts,more,nextCursor:more && hasCursor ? sort : null,
    warning:more && !hasCursor ? 'MISSING_SORT_KEY' : undefined};
}

export function eventParents(items) {
  return Array.isArray(items) ? items.filter(p => p?.type === 'event' &&
    typeof p.id === 'string' && p.id.trim() && typeof p.index === 'string' && p.index.trim()) : [];
}

// Only translate conjunctions of exact keyword predicates. Other KQL stays native.
function keywordFilters(query) {
  const filters = [];
  const clause = /([\w.]+)\s*:\s*("(?:[^"\\]|\\["\\])*"|[0-9]+|[A-Za-z0-9_.-]+)\s*/y;
  const keywords = /^(?:event\.(?:code|action|dataset|category|outcome)|data_stream\.namespace|host\.name|user\.(?:target\.)?name|process\.name|winlog\.event_data\.\w+|(?:source|destination)\.ip)$/;
  let rest = query.trim();
  while (rest) {
    clause.lastIndex = 0;
    const match = clause.exec(rest);
    if (!match || !keywords.test(match[1])) return null;
    const raw = match[2];
    if (/^(?:and|or|not)$/i.test(raw)) return null;
    const value = raw.startsWith('"') ? JSON.parse(raw) : raw;
    filters.push({term:{[match[1]]:value}});
    rest = rest.slice(clause.lastIndex);
    if (!rest) return filters;
    if (!/^and\s+\S/i.test(rest)) return null;
    rest = rest.replace(/^and\s+/i,'');
  }
  return null;
}

async function thresholdEvents(call,alert,parent,threshold,query,limit,spaceUrl) {
  const namespace = spacePath(spaceUrl).split('/').at(-1);
  if (!namespace || !['logs-*'+namespace,'logs-*-'+namespace].includes(parent?.index) || !/^[\w-]+$/.test(namespace)) return;
  const filters = typeof query === 'string' && keywordFilters(query);
  if (!filters || !filters.some(f => f.term['data_stream.namespace'] === namespace)) return;
  const terms = threshold.terms;
  if (!Array.isArray(terms) || !terms.length || !terms.every(t =>
    /^[\w.]+$/.test(t?.field) && typeof t.value === 'string' && t.value.length)) return;
  const from = Date.parse(threshold.from);
  const to = Date.parse(alert._source['kibana.alert.original_time']);
  if (!Number.isFinite(from) || !Number.isFinite(to) || from > to) return;
  const index = 'logs-*-' + namespace;
  const timeField = alert._source['kibana.alert.rule.parameters.timestamp_override'] ??
    alert._source['kibana.alert.rule.parameters']?.timestamp_override ?? '@timestamp';
  if (!/^[\w.@]+$/.test(timeField)) return;
  const filter = [{range:{[timeField]:{gte:from,lte:to}}},...filters,
    ...terms.map(t=>({term:{[t.field]:t.value}}))];
  const hits = await search(call,index,{size:limit,track_total_hits:true,sort:[{[timeField]:'asc'}],
    _source:[...eventFields,timeField],query:{bool:{filter}}},true,spaceUrl);
  const total = hits.total?.value ?? hits.total;
  return {alert,index,events:hits.hits,filter,original:null,source:'Threshold candidates',
    linkType:'THRESHOLD_CANDIDATES',contextTotal:total,expectedCount:threshold.count,
    truncated:total>hits.hits.length || hits.total?.relation==='gte',
    warning:total===threshold.count?'THRESHOLD_CANDIDATES':'THRESHOLD_COUNT_MISMATCH'};
}

export async function elastic(call, args) {
  const {operation, id, ancestorId, spaceUrl, limit = 20, minutes = 15} = args;
  if (operation === 'inventory') return alertInventory(call,args);
  const prefix = spacePath(spaceUrl);
  if (operation === 'views') {
    const rawViews = await call(prefix + '/api/data_views');
    if (args.raw === true) return rawViews;
    const list = Array.isArray(rawViews?.data_view) ? rawViews.data_view : [];
    return {
      data_view: list.map(v => ({
        id: v.id,
        title: v.title,
        timeFieldName: v.timeFieldName ?? null
      }))
    };
  }
  const alerts = await search(call, alertIndex(spaceUrl), {
    size:id ? 1 : limit, sort:[{'@timestamp':'desc'}],
    _source:[...fields,'process.entity_id','process.name','process.command_line','process.executable','event.dataset','cliIP','reqHost','kibana.alert.rule.name','kibana.alert.threshold_result','kibana.alert.rule.parameters.query','kibana.alert.rule.parameters.threshold','kibana.alert.rule.parameters.timestamp_override','kibana.alert.rule.rule_id','kibana.alert.rule.uuid','kibana.alert.rule.revision','kibana.alert.rule.version','kibana.alert.ancestors','kibana.alert.original_time'],
    query:id ? {ids:{values:[id]}} : {term:{'kibana.alert.workflow_status':'open'}}
  }, false, spaceUrl);
  if (operation === 'alerts') return alerts;
  const source = alerts[0]?._source;
  if (!source) throw Error('ALERT_NOT_FOUND');
  const get = key => source[key] ?? key.split('.').reduce((obj,part)=>obj?.[part],source);
  const rawAncestors = get('kibana.alert.ancestors');
  const strictParents = eventParents(rawAncestors);
  const parents = strictParents.length ? strictParents
    : Array.isArray(rawAncestors) ? rawAncestors.filter(p => p?.type === 'event' && typeof p.index === 'string' && p.index.trim() && p.id === undefined) : [];
  if (!parents.length) {
    if (ancestorId) throw Error('ANCESTOR_NOT_IN_ALERT');
    const time = Date.parse(get('kibana.alert.original_time') || get('@timestamp'));
    const terms = ['process.entity_id','host.name','source.ip','destination.ip','cliIP','reqHost','user.name']
      .map(field => ({field,value:get(field)})).filter(t => typeof t.value === 'string' && t.value.trim());
    let ruleQuery = get('kibana.alert.rule.parameters.query');
    const ruleId = get('kibana.alert.rule.rule_id');
    const uuid = get('kibana.alert.rule.uuid');
    const revision = get('kibana.alert.rule.revision');
    const version = get('kibana.alert.rule.version');
    let rule = {ruleId, uuid, alertRevision:revision, alertVersion:version, source:'alert'};
    if (typeof ruleQuery !== 'string' || !ruleQuery.trim()) {
      ruleQuery = undefined;
      rule.source = 'unavailable';
      const key = typeof ruleId === 'string' && ruleId.trim() ? 'rule_id' : 'id';
      const value = key === 'rule_id' ? ruleId : uuid;
      if (typeof value !== 'string' || !value.trim()) rule.error = 'ELASTIC_RULE_ID_MISSING';
      else {
        try {
          const definition = await call(prefix + '/api/detection_engine/rules?' + new URLSearchParams({[key]:value}));
          if ((key === 'rule_id' ? definition?.rule_id : definition?.id) !== value ||
              (uuid && definition.id !== uuid)) throw Error('ELASTIC_RULE_ID_MISMATCH');
          rule = {...rule,source:'current_definition',revision:definition.revision,version:definition.version,
            language:definition.language,type:definition.type,from:definition.from,to:definition.to,
            index:definition.index,filters:definition.filters,exceptionLists:definition.exceptions_list,
            revisionStatus:Number.isInteger(revision) && Number.isInteger(definition.revision)
              ? revision === definition.revision ? 'matches' : 'differs' : 'unknown'};
          ruleQuery = typeof definition.query === 'string' && definition.query.trim() ? definition.query : undefined;
          if (!ruleQuery) rule.error = 'ELASTIC_RULE_QUERY_MISSING';
        } catch (error) {
          rule.error = /^[A-Za-z0-9_]+$/.test(error.message) ? error.message : 'ELASTIC_RULE_LOOKUP_FAILED';
          rule.diagnostic = explainToolError(rule.error,error.details);
        }
      }
    }
    const processName = get('process.name');
    const executable = get('process.executable');
    if (typeof executable === 'string' && executable.trim()) terms.push({field:'process.executable',value:executable});
    else if (typeof processName === 'string' && processName.trim()) terms.push({field:'process.name',value:processName});
    const windowMs = Math.min(minutes,2)*60000;
    const suggested = terms.length && Number.isFinite(time) ? {
      spaceUrl, terms, limit:10, from:new Date(time-windowMs).toISOString(), to:new Date(time+windowMs).toISOString()
    } : undefined;
    if (rule.error) {
      if (!/^[A-Za-z0-9_]+$/.test(rule.error)) rule.error = 'ELASTIC_RULE_LOOKUP_FAILED';
      rule.diagnostic ??= explainToolError(rule.error);
    }
    return {alert:alerts[0],events:[],state:'NO_EVENT_ANCESTOR',suggested,dataset:get('event.dataset'),ruleQuery,rule,
      next:suggested ? 'Use suggested as time and entity scope. Read the rule query and add its event-level behavior predicates before searching. For a process launch, select the process dataset and filter on process names or command-line conditions from the rule. Use exact terms in Discover, KQL for alternatives. If rule conditions and process fields are unavailable, report that behavior could not be verified. Host-only hits are context.'
        : 'Check source fields and event time before searching. Do not run an unfiltered search.'};
  }
  if(!ancestorId&&parents.length>1)return {alert:alerts[0],parents,events:[],state:'SELECT_ANCESTOR_ID'};
  const parent=ancestorId?parents.find(item=>item.id===ancestorId):parents[0];
  if(!parent)throw Error('ANCESTOR_NOT_IN_ALERT');
  const threshold = get('kibana.alert.threshold_result');
  if (threshold) {
    const query = get('kibana.alert.rule.parameters.query') ?? get('kibana.alert.rule.parameters')?.query;
    const candidates = await thresholdEvents(call,alerts[0],parent,threshold,query,limit,spaceUrl);
    if (candidates) return candidates;
  }
  const index = eventIndex(parent.index);
  const timestamp = Date.parse(get('kibana.alert.original_time') || get('@timestamp'));
  if (!Number.isFinite(timestamp)) throw Error('NO_EVENT_TIME');
  const filter = [{range:{'@timestamp':{gte:timestamp-minutes*60000,lte:timestamp+minutes*60000}}}];
  for (const key of fields.slice(1)) {
    const value = get(key);
    if (typeof value === 'string' || typeof value === 'number') filter.push({term:{[key]:value}});
  }
  const matches = parent.id ? await originalsById(call,index,[parent.id],spaceUrl) : new Map();
  const original = matches.get(parent.id);
  if (original === null) throw Error('AMBIGUOUS_EVENT_INDEX');
  if (filter.length === 1) {
    for (const key of ['cliIP','reqHost','sophos_central.event.type',...fields.slice(1)]) {
      const value = get(key) ?? original?._source?.[key] ?? key.split('.').reduce((o,k)=>o?.[k],original?._source);
      if (typeof value === 'string' || typeof value === 'number') filter.push({term:{[key]:value}});
    }
  }
  if (filter.length === 1 && parent.id) filter.push({ids:{values:[parent.id]}});
  if (filter.length === 1) throw Error('NO_TRACE_FIELDS');
  const contextIndex = matches.partial && original?._index ? eventIndex(original._index) : index;
  const events = await search(call,contextIndex,{size:limit+1,sort:[{'@timestamp':'desc'}],
    _source:eventFields,query:{bool:{filter}}},false,spaceUrl);
  return {alert:alerts[0],index:contextIndex,timestamp,selectedAncestor:parent.id,original:original ?? null,filter,events:events.slice(0,limit),
    warning:matches.partial?'PARTIAL_EVENT_INDEX':undefined,truncated:!!matches.partial||events.length>limit};
}

export async function discover(call,{viewId,from,to,terms,limit=30,fields:selectedFields,rawSource=false,withMeta=false,spaceUrl,knownViews}){
 const view=await dataView(call,spaceUrl,viewId,knownViews);
 const hasRange=Boolean(from&&to);
 if(Boolean(from)!==Boolean(to))throw Error('INVALID_RANGE');
 if(hasRange&&!(Date.parse(from)<Date.parse(to)))throw Error('INVALID_RANGE');
 if(hasRange&&!view.timeField)throw Error('DATA_VIEW_NO_TIME_FIELD');
 const filter=[];
 if(hasRange)filter.push({range:{[view.timeField]:{gte:from,lte:to}}});
 for(const item of terms){
   if(Array.isArray(item.values)&&item.values.length){
     filter.push({terms:{[item.field]:item.values}});
   }else{
     filter.push({term:{[item.field]:item.value}});
   }
 }
 const source=rawSource?true:Array.isArray(selectedFields)&&selectedFields.length?selectedFields:view.timeField?[...eventFields,view.timeField]:eventFields;
 const body={
   size:limit+1,
   ...(hasRange?{sort:[{[view.timeField]:'asc'}]}:{}),
   _source:source,
   query:filter.length?{bool:{filter}}:{match_all:{}}
 };
 if(withMeta){
   const raw=await search(call,view.title,body,true,spaceUrl);
   const hits=Array.isArray(raw?.hits)?raw.hits:[];
   const total=raw?.total?.value??raw?.total??hits.length;
   return {view:view.title,timeField:view.timeField,filter,total,events:hits.slice(0,limit),truncated:hits.length>limit};
 }
 const events=await search(call,view.title,body,false,spaceUrl);
 return {view:view.title,timeField:view.timeField,filter,events:events.slice(0,limit),truncated:events.length>limit};
}
export async function searchDsl(call,{
  index,from,to,timeField='@timestamp',query,aggs,sort,sourceFields,rawSource=false,
  limit=10,trackTotalHits=true,excludeNulls=true,maxCellChars=1200,raw=false,spaceUrl
}){
  const target=validateIndexPattern(index);
  if(Boolean(from)!==Boolean(to))throw Error('INVALID_RANGE');
  const hasRange=Boolean(from&&to);
  if(hasRange&&!(Date.parse(from)<Date.parse(to)))throw Error('INVALID_RANGE');
  const safeLimit=rawSource?Math.min(limit,10):Math.min(Math.max(0,limit),100);
  const baseQuery=query&&typeof query==='object'&&!Array.isArray(query)?query:{match_all:{}};
  const finalQuery=hasRange
    ? {bool:{filter:[{range:{[timeField]:{gte:from,lt:to}}},baseQuery]}}
    : baseQuery;
  const body={
    size:safeLimit,
    track_total_hits:trackTotalHits,
    query:finalQuery,
    ...(aggs&&typeof aggs==='object'?{aggs}:{}),
    ...(Array.isArray(sort)&&sort.length?{sort}:{}),
    ...(rawSource?{}:Array.isArray(sourceFields)&&sourceFields.length?{_source:sourceFields}:{})
  };
  const prefix=spacePath(spaceUrl);
  const response=await call(prefix+'/internal/search/es',{method:'POST',data:{params:{index:target,body}}});
  const payload=response?.rawResponse??response??{};
  const warnings=[];
  if(response?.isRunning)warnings.push('RUNNING');
  if(response?.isPartial)warnings.push('PARTIAL_RESULT');
  if(payload.timed_out)warnings.push('TIMED_OUT');
  const shards=normalizeShards(payload._shards);
  if(shards&&shards.failed>0)warnings.push('SHARDS_FAILED');
  if(rawSource&&limit>10)warnings.push('RAW_SOURCE_LIMIT_CAPPED_10');
  const rawHits=Array.isArray(payload.hits?.hits)?payload.hits.hits:[];
  const totalObj=payload.hits?.total;
  const total=totalObj&&typeof totalObj==='object'?totalObj.value:totalObj??rawHits.length;
  const totalRelation=totalObj&&typeof totalObj==='object'?totalObj.relation:'eq';
  const state={truncated:0,droppedNulls:0};
  const hits=rawHits.map(h=>({
    _index:h._index,
    _id:h._id,
    ...(h.sort?{sort:h.sort}:{}),
    _source:raw?h._source:compactSource(h._source,{excludeNulls,maxChars:maxCellChars},state)
  }));
  if(state.truncated>0)warnings.push('CELL_VALUES_TRUNCATED');
  return {
    index:target,
    total,
    totalRelation,
    shards,
    timedOut:Boolean(payload.timed_out),
    isPartial:Boolean(response?.isPartial),
    warnings,
    ...(payload.aggregations?{aggregations:payload.aggregations}:{}),
    hits,
    truncated:totalRelation==='gte'||total>hits.length||state.truncated>0,
    ...(state.truncated>0?{truncatedCells:state.truncated}:{}),
    ...(state.droppedNulls>0?{droppedNullFields:state.droppedNulls}:{}),
    consoleQuery:formatConsoleQuery(target,body)
  };
}
export async function listIndices(call,{mode='indices',pattern='*',limit=50,spaceUrl}={}){
  const target=validateIndexPattern(pattern);
  const safeLimit=Math.min(Math.max(1,limit),200);
  const prefix=spacePath(spaceUrl);
  const regex=globToRegex(target);
  if(mode==='indices'||mode==='data_streams'){
    const routes=mode==='data_streams'
      ? ['/internal/index_management/data_streams','/api/index_management/data_streams']
      : ['/internal/index_management/indices','/api/index_management/indices'];
    let lastReason;
    for(const route of routes){
      try{
        const data=await call(prefix+route);
        const list=Array.isArray(data)?data:Array.isArray(data?.data_streams)?data.data_streams:Array.isArray(data?.indices)?data.indices:null;
        if(list){
          const items=list
            .filter(item=>regex.test(String(item?.name??item?.index??'')))
            .slice(0,safeLimit)
            .map(item=>mode==='data_streams'
              ? {name:item.name,timestampField:item.timestamp_field?.name??'@timestamp',indicesCount:item.indices?.length??item.indicesCount??null,status:item.status??null}
              : {name:item.name??item.index,docsCount:item.docsCount??item.docs_count??null,storeSize:item.storeSize??item.store_size??null,status:item.status??null});
          return {mode,pattern:target,source:'kibana_api',route,total:items.length,items};
        }
      }catch(error){
        if(FATAL_EXT_ERRORS.has(error?.message))throw error;
        lastReason=error?.message??'API_UNAVAILABLE';
      }
    }
    const fallback=await searchDsl(call,{
      index:target,
      limit:0,
      aggs:{by_index:{terms:{field:'_index',size:safeLimit}}},
      spaceUrl
    });
    const buckets=fallback.aggregations?.by_index?.buckets??[];
    return {
      mode,
      pattern:target,
      source:'search_fallback',
      fallbackReason:lastReason??'KIBANA_API_UNAVAILABLE',
      total:buckets.length,
      warnings:fallback.warnings,
      shards:fallback.shards,
      items:buckets.map(b=>({name:b.key,docsCount:b.doc_count})),
      consoleQuery:fallback.consoleQuery
    };
  }
  if(mode!=='fields')throw Error('INVALID_OPERATION');
  const sample=await searchDsl(call,{
    index:target,
    limit:3,
    rawSource:true,
    excludeNulls:false,
    maxCellChars:0,
    aggs:{has_timestamp:{filter:{exists:{field:'@timestamp'}}}},
    spaceUrl
  });
  const typeMap=new Map();
  for(const hit of sample.hits){
    flattenFieldTypes(hit._source,'',typeMap);
  }
  const fieldsList=[...typeMap.entries()]
    .sort((a,b)=>a[0].localeCompare(b[0]))
    .slice(0,safeLimit)
    .map(([field,types])=>({field,types:[...types].sort()}));
  const hasTimestamp=(sample.aggregations?.has_timestamp?.doc_count??0)>0;
  return {
    mode,
    pattern:target,
    source:'search_fallback',
    sampledDocs:sample.hits.length,
    totalDocs:sample.total,
    hasTimestamp,
    warnings:sample.warnings,
    shards:sample.shards,
    totalFieldsDetected:typeMap.size,
    fields:fieldsList,
    truncated:typeMap.size>safeLimit,
    consoleQuery:sample.consoleQuery
  };
}
export async function languageSearch(call,{viewId,from,to,query,limit=30,lang,excludeNullColumns=true,maxCellChars=1200,raw=false,spaceUrl}){
 let catalog;
 if(lang==='esql'){
   const title=query.split('|')[0].trim().replace(/^from\s+/i,'');
   catalog=await call(spacePath(spaceUrl)+'/api/data_views');
   const views=catalog.data_view;
   const match=views.find(v=>v.title===title);
   if(match)viewId=match.id;
   else if(!viewId)throw Error('FROM_MUST_MATCH_VIEW');
 }
 const view=await dataView(call,spaceUrl,viewId,catalog);
 if(Boolean(from)!==Boolean(to))throw Error('INVALID_RANGE');
 const hasRange=Boolean(from&&to);
 if(hasRange&&!(Date.parse(from)<Date.parse(to)))throw Error('INVALID_RANGE');
 if(hasRange&&!view.timeField)throw Error('DATA_VIEW_NO_TIME_FIELD');
 const range=hasRange?{range:{[view.timeField]:{gte:from,lt:to}}}:null;
 if(lang==='kql'){
 const translated = keywordFilters(query);
 const predicates = translated ?? [{kql:{query}}];
 const filter=range?[range,...predicates]:predicates;
 let events;
 try {
   events = await search(call,view.title,{size:limit+1,...(hasRange?{sort:[{[view.timeField]:'desc'}]}:{}),
     _source:view.timeField?[...eventFields,view.timeField]:eventFields,query:{bool:{filter}}},false,spaceUrl);
 } catch (error) {
   if (!translated && error.message === 'elk_HTTP_400' &&
       (error.details?.reason === 'kql_unsupported' || /unknown query \[kql\]/i.test(error.details?.serverMessage ?? ''))) {
     throw Object.assign(Error('ELASTIC_KQL_UNSUPPORTED'), {details:error.details});
   }
   throw error;
 }
 return {view:view.title,lang,timeField:view.timeField,events:events.slice(0,limit),truncated:events.length>limit};
 }
 if(!/^from\s+/i.test(query)||query.split('|')[0].trim().replace(/^from\s+/i,'')!==view.title)throw Error('FROM_MUST_MATCH_VIEW');
 const prefix=spacePath(spaceUrl);
 const params=range?{query,filter:range}:{query};
 let result;
 for(let i=0;i<25;i++){
 const id=result?.id;
 result=await call(prefix+'/internal/search/esql_async'+(id?'/'+encodeURIComponent(id):''),{method:'POST',data:id?{id,params:{},stream:false}:{params,stream:false}});
 if(!result.isRunning)break;
 if(!result.id)throw Error('ESQL_NO_JOB');
 await wait(1000);
 }
 const rawRes=result.rawResponse??result;
 if(result.isRunning||result.isPartial||rawRes.is_partial)throw Error('ESQL_INCOMPLETE');
 if(!Array.isArray(rawRes.values)||!Array.isArray(rawRes.columns))throw Error('ESQL_RESULT_UNAVAILABLE');
 const slicedRows=rawRes.values.slice(0,limit);
 const warnings=[];
 const originalColumnCount=rawRes.columns.length;
 if(originalColumnCount>25)warnings.push('WIDE_RESULT_USE_KEEP');
 let keepIdx=rawRes.columns.map((_,i)=>i);
 let droppedNullColumns=0;
 if(!raw&&excludeNullColumns&&slicedRows.length>0){
   const nonNull=keepIdx.filter(i=>slicedRows.some(row=>row[i]!==null&&row[i]!==undefined));
   if(nonNull.length>0){
     droppedNullColumns=keepIdx.length-nonNull.length;
     keepIdx=nonNull;
   }
 }
 const columns=keepIdx.map(i=>rawRes.columns[i]);
 const state={truncated:0};
 const rows=slicedRows.map(row=>keepIdx.map(i=>raw?row[i]:truncateValue(row[i],maxCellChars,state)));
 if(state.truncated>0)warnings.push('CELL_VALUES_TRUNCATED');
 return {
   view:view.title,
   lang,
   columns,
   rows,
   truncated:rawRes.values.length>limit||state.truncated>0,
   ...(warnings.length?{warnings}:{}),
   ...(droppedNullColumns>0?{droppedNullColumns}:{}),
   ...(state.truncated>0?{truncatedCells:state.truncated}:{})
 };
}


