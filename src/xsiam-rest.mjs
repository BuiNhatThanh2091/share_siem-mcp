import { createHash, randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';

export const XSIAM_REST_OPERATIONS = Object.freeze([
  'tenant_info',
  'get_quota',
  'get_alerts',
  'get_alert_multi_events',
  'get_incident_extra_data',
  'get_incidents',
  'get_endpoints',
  'get_datasets',
  'get_lookup_data',
  'get_risk_score',
  'get_risky_users',
  'get_risky_hosts',
  'run_xql_api'
]);

const OPERATION_META = {
  tenant_info: { path: '/public_api/v1/system/get_tenant_info', cuCost: 'NONE_EXPECTED', category: 'P0' },
  get_quota: { path: '/public_api/v1/xql/get_quota', cuCost: 'NONE_EXPECTED', category: 'P0' },
  get_alerts: { path: '/public_api/v1/alerts/get_alerts', cuCost: 'ZERO_XQL_CU_VERIFIED', category: 'P0' },
  get_alert_multi_events: { path: '/public_api/v2/alerts/get_alerts_multi_events', cuCost: 'ZERO_XQL_CU_VERIFIED', category: 'P0' },
  get_incident_extra_data: { path: '/public_api/v1/incidents/get_incident_extra_data', cuCost: 'ZERO_XQL_CU_VERIFIED', category: 'P0' },
  get_endpoints: { path: '/public_api/v1/endpoints/get_endpoints', cuCost: 'NONE_EXPECTED', category: 'P0' },
  get_incidents: { path: '/public_api/v1/incidents/get_incidents', cuCost: 'NONE_EXPECTED', category: 'P1' },
  get_datasets: { path: '/public_api/v1/xql/get_datasets', cuCost: 'NONE_EXPECTED', category: 'P1' },
  get_lookup_data: { path: '/public_api/v1/xql/lookups/get_data', cuCost: 'NONE_EXPECTED', category: 'P1' },
  get_risk_score: { path: '/public_api/v1/get_risk_score', cuCost: 'NONE_EXPECTED', category: 'P1' },
  get_risky_users: { path: '/public_api/v1/get_risky_users', cuCost: 'NONE_EXPECTED', category: 'P1' },
  get_risky_hosts: { path: '/public_api/v1/get_risky_hosts', cuCost: 'NONE_EXPECTED', category: 'P1' },
  run_xql_api: { path: '/public_api/v1/xql/start_xql_query', cuCost: 'CONSUMES_XQL_CU', category: 'LAST_RESORT' }
};

let cachedWindowsUserApiKey = undefined;
function readWindowsUserEnvKey() {
  if (process.platform !== 'win32') return '';
  if (cachedWindowsUserApiKey !== undefined) return cachedWindowsUserApiKey;
  try {
    const out = execFileSync('reg.exe', ['query', 'HKCU\\Environment', '/v', 'XSIAM_API_KEY'], {
      encoding: 'utf8',
      timeout: 3000,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'ignore']
    });
    const m = out.match(/XSIAM_API_KEY\s+REG_(?:SZ|EXPAND_SZ)\s+(.+)/);
    cachedWindowsUserApiKey = m ? m[1].trim() : '';
  } catch {
    cachedWindowsUserApiKey = '';
  }
  return cachedWindowsUserApiKey;
}

export function resolveXsiamRestConfig({ expectedConsoleOrigin = null, env = process.env } = {}) {
  let baseUrl = String(env.XSIAM_BASE_URL || env.SOC_XSIAM_API_BASE_URL || '').trim();
  const fqdn = String(env.XSIAM_FQDN || '').trim().replace(/^https?:\/\//i, '').replace(/\/+$/, '');
  if (!baseUrl && fqdn) {
    baseUrl = `https://${fqdn.startsWith('api-') ? fqdn : `api-${fqdn}`}`;
  }
  baseUrl = baseUrl.replace(/\/+$/, '');
  const apiKeyId = String(env.XSIAM_API_KEY_ID || env.SOC_XSIAM_API_KEY_ID || '').trim();
  let apiKey = String(env.XSIAM_API_KEY || env.SOC_XSIAM_API_KEY || '').trim();
  if (!apiKey && env === process.env) {
    apiKey = readWindowsUserEnvKey();
  }
  const authType = String(env.XSIAM_AUTH_TYPE || env.SOC_XSIAM_AUTH_TYPE || 'advanced').trim().toLowerCase() || 'advanced';

  const missing = [];
  if (!baseUrl) missing.push('XSIAM_BASE_URL');
  if (!apiKeyId) missing.push('XSIAM_API_KEY_ID');
  if (!apiKey) missing.push('XSIAM_API_KEY');
  if (missing.length) {
    throw Error(`XSIAM_REST_CONFIG_MISSING:${missing.join(',')}`);
  }
  if (!['standard', 'advanced'].includes(authType)) {
    throw Error(`XSIAM_REST_AUTH_TYPE_INVALID:${authType}`);
  }

  let parsedApi;
  try {
    parsedApi = new URL(baseUrl);
  } catch {
    throw Error('XSIAM_REST_BASE_URL_INVALID');
  }
  if (parsedApi.protocol !== 'https:' && parsedApi.hostname !== '127.0.0.1' && parsedApi.hostname !== 'localhost') {
    throw Error('XSIAM_REST_HTTPS_REQUIRED');
  }

  if (expectedConsoleOrigin) {
    const consoleHost = new URL(expectedConsoleOrigin).hostname.toLowerCase();
    const apiHost = parsedApi.hostname.toLowerCase();
    if (apiHost !== consoleHost && apiHost !== `api-${consoleHost}` && !['127.0.0.1', 'localhost'].includes(apiHost)) {
      throw Error(`XSIAM_API_TENANT_MISMATCH:console=${consoleHost}:api=${apiHost}`);
    }
  }

  const timeoutMs = Math.max(5000, Math.min(120000, Number(env.XSIAM_REST_TIMEOUT_MS || 45000)));
  return { baseUrl, apiKeyId, apiKey, authType, timeoutMs };
}

export function buildXsiamAuthHeaders({ apiKey, apiKeyId, authType = 'advanced', nonce = null, timestamp = null }) {
  const headers = {
    'x-xdr-auth-id': String(apiKeyId),
    'content-type': 'application/json'
  };
  if (authType === 'advanced') {
    const effectiveNonce = nonce || randomBytes(32).toString('hex');
    const effectiveTs = timestamp !== null && timestamp !== undefined ? String(timestamp) : String(Date.now());
    const signature = createHash('sha256')
      .update(`${apiKey}${effectiveNonce}${effectiveTs}`, 'utf8')
      .digest('hex');
    headers.Authorization = signature;
    headers['x-xdr-nonce'] = effectiveNonce;
    headers['x-xdr-timestamp'] = effectiveTs;
  } else {
    headers.Authorization = apiKey;
  }
  return headers;
}

async function postXsiamJson(cfg, path, body, { fetchImpl = fetch, timeoutMs = cfg.timeoutMs } = {}) {
  let lastError = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const headers = buildXsiamAuthHeaders(cfg);
      const res = await fetchImpl(`${cfg.baseUrl}${path}`, {
        method: 'POST',
        headers,
        body: JSON.stringify(body ?? {}),
        redirect: 'error',
        signal: AbortSignal.timeout(timeoutMs)
      });
      const rawText = await res.text();
      let parsed = null;
      try { parsed = rawText ? JSON.parse(rawText) : {}; } catch { parsed = null; }

      if (res.ok) {
        return { statusCode: res.status, data: parsed ?? { rawText } };
      }

      const retryable = res.status === 429 || res.status >= 500;
      const errMsg = parsed?.reply?.err_msg || parsed?.err_msg || parsed?.error || res.statusText || `HTTP_${res.status}`;
      const errExtra = parsed?.reply?.err_extra ? `:${parsed.reply.err_extra}` : '';
      const err = Object.assign(Error(`XSIAM_REST_HTTP_${res.status}:${errMsg}${errExtra}`), {
        httpStatus: res.status,
        retryable
      });
      if (!retryable || attempt === 2) throw err;
      lastError = err;
    } catch (e) {
      if (e.httpStatus && !e.retryable) throw e;
      lastError = e;
      if (attempt === 2) throw e;
    }
    await new Promise(r => setTimeout(r, [400, 1000][attempt] || 1000));
  }
  throw lastError || Error('XSIAM_REST_REQUEST_FAILED');
}

function normalizeFilterArray(existing) {
  return Array.isArray(existing) ? [...existing] : [];
}

function buildXsiamRequestBody(operation, { params = {}, issueIds = [], incidentId = null, hostname = null } = {}) {
  const src = params && typeof params === 'object' ? { ...params } : {};
  const reqData = src.request_data && typeof src.request_data === 'object' ? { ...src.request_data } : { ...src };

  if (operation === 'tenant_info') return {};
  if (operation === 'get_quota') return { request_data: {} };

  if (operation === 'get_alerts' || operation === 'get_alert_multi_events') {
    const filters = normalizeFilterArray(reqData.filters);
    const ids = (Array.isArray(issueIds) ? issueIds : []).map(x => Number(x)).filter(n => Number.isInteger(n) && n > 0);
    if (ids.length && !filters.some(f => f?.field === 'alert_id_list')) {
      filters.push({ field: 'alert_id_list', operator: 'in', value: ids });
    }
    if (filters.length) reqData.filters = filters;
    if (reqData.search_from === undefined) reqData.search_from = 0;
    if (reqData.search_to === undefined) reqData.search_to = Math.max(20, ids.length || 20);
    if (!reqData.sort) reqData.sort = { field: 'creation_time', keyword: 'desc' };
    return { request_data: reqData };
  }

  if (operation === 'get_incident_extra_data') {
    const id = String(incidentId || reqData.incident_id || '').trim();
    if (!id) throw Error('XSIAM_REST_INCIDENT_ID_REQUIRED');
    reqData.incident_id = id;
    if (reqData.alerts_limit === undefined) reqData.alerts_limit = 100;
    return { request_data: reqData };
  }

  if (operation === 'get_incidents') {
    const filters = normalizeFilterArray(reqData.filters);
    if (incidentId && !filters.some(f => f?.field === 'incident_id_list' || f?.field === 'incident_id')) {
      filters.push({ field: 'incident_id_list', operator: 'in', value: [String(incidentId)] });
    }
    if (filters.length) reqData.filters = filters;
    if (reqData.search_from === undefined) reqData.search_from = 0;
    if (reqData.search_to === undefined) reqData.search_to = 20;
    if (!reqData.sort) reqData.sort = { field: 'creation_time', keyword: 'desc' };
    return { request_data: reqData };
  }

  if (operation === 'get_endpoints') {
    const filters = normalizeFilterArray(reqData.filters);
    if (hostname && !filters.some(f => f?.field === 'hostname')) {
      filters.push({ field: 'hostname', operator: 'in', value: [String(hostname)] });
    }
    if (filters.length) reqData.filters = filters;
    if (reqData.search_from === undefined) reqData.search_from = 0;
    if (reqData.search_to === undefined) reqData.search_to = 20;
    return { request_data: reqData };
  }

  if (operation === 'get_lookup_data') {
    if (!reqData.lookup_name) throw Error('XSIAM_REST_LOOKUP_NAME_REQUIRED');
    if (reqData.limit === undefined) reqData.limit = 100;
    return { request_data: reqData };
  }

  if (operation === 'get_risk_score') {
    if (!reqData.id) throw Error('XSIAM_REST_RISK_ENTITY_ID_REQUIRED');
    return { request_data: { id: String(reqData.id), ...(reqData.type ? { type: String(reqData.type) } : {}) } };
  }

  if (operation === 'run_xql_api') {
    const query = String(reqData.query || '').trim();
    if (!query) throw Error('XSIAM_REST_XQL_QUERY_REQUIRED');
    const timeframe = reqData.timeframe || { relativeTime: 86400000 };
    return { request_data: { query, timeframe, ...(reqData.tenants ? { tenants: reqData.tenants } : {}) } };
  }

  return { request_data: reqData };
}

function summarizeCompleteness(operation, requestBody, data) {
  const reply = data?.reply ?? data ?? {};
  const reqData = requestBody?.request_data || {};
  const searchFrom = Number.isInteger(reqData.search_from) ? reqData.search_from : 0;
  const searchTo = Number.isInteger(reqData.search_to) ? reqData.search_to : null;

  const list = reply.alerts || reply.incidents || reply.endpoints || reply.data || null;
  const resultCount = Number.isInteger(reply.result_count)
    ? reply.result_count
    : (Array.isArray(list) ? list.length : null);
  const totalCount = Number.isInteger(reply.total_count) ? reply.total_count : null;

  let hasMore = false;
  let nextOffset = null;
  if (totalCount !== null && resultCount !== null) {
    hasMore = searchFrom + resultCount < totalCount;
    if (hasMore) nextOffset = searchFrom + resultCount;
  } else if (searchTo !== null && resultCount !== null && searchTo > searchFrom) {
    hasMore = resultCount >= (searchTo - searchFrom);
    if (hasMore) nextOffset = searchFrom + resultCount;
  }

  return {
    totalCount,
    resultCount,
    hasMore,
    pagination: searchTo !== null ? { searchFrom, searchTo, nextOffset } : null
  };
}

export async function executeXsiamRestOperation({
  operation,
  params = {},
  issueIds = [],
  incidentId = null,
  hostname = null,
  expectedConsoleOrigin = null,
  allowXqlApi = false,
  config = null,
  fetchImpl = fetch,
  env = process.env
} = {}) {
  if (!XSIAM_REST_OPERATIONS.includes(operation)) {
    throw Error(`XSIAM_REST_OPERATION_UNSUPPORTED:${operation}`);
  }
  if (operation === 'run_xql_api' && !allowXqlApi) {
    throw Error('XSIAM_XQL_API_OPT_IN_REQUIRED: XQL API is last-resort only; use Browser XQL UI or Cortex Assistant, or pass allowXqlApi=true explicitly.');
  }
  const cfg = config || resolveXsiamRestConfig({ expectedConsoleOrigin, env });
  const meta = OPERATION_META[operation];
  const body = buildXsiamRequestBody(operation, { params, issueIds, incidentId, hostname });

  if (operation === 'run_xql_api') {
    const startRes = await postXsiamJson(cfg, meta.path, body, { fetchImpl });
    const queryId = startRes.data?.reply;
    if (!queryId || typeof queryId !== 'string') {
      throw Error('XSIAM_XQL_API_START_FAILED');
    }
    const deadline = Date.now() + Math.max(15000, Number(params?.pollTimeoutMs || 90000));
    let last = null;
    while (Date.now() < deadline) {
      const res = await postXsiamJson(cfg, '/public_api/v1/xql/get_query_results', {
        request_data: {
          query_id: queryId,
          pending_flag: true,
          limit: Number(params?.limit || 100),
          format: 'json'
        }
      }, { fetchImpl });
      last = res.data?.reply || res.data;
      if (last?.status === 'SUCCESS') {
        const rows = last?.results?.data || [];
        return {
          platform: 'XSIAM',
          executionMode: 'REST_API',
          operation,
          category: meta.category,
          apiBaseUrl: cfg.baseUrl,
          statusCode: res.statusCode,
          queryId,
          totalCount: Number.isInteger(last.number_of_results) ? last.number_of_results : rows.length,
          resultCount: rows.length,
          hasMore: Boolean(last?.results?.stream_id),
          streamId: last?.results?.stream_id || null,
          truncated: Boolean(last?.results?.stream_id),
          pagination: null,
          cuCostNotice: meta.cuCost,
          observedAt: new Date().toISOString(),
          reply: last
        };
      }
      if (last?.status === 'FAIL' || last?.status === 'FAILED') {
        throw Error(`XSIAM_XQL_API_FAILED:${JSON.stringify(last)}`);
      }
      await new Promise(r => setTimeout(r, 1200));
    }
    throw Object.assign(Error(`XSIAM_XQL_API_POLL_TIMEOUT:${queryId}`), { retryable: true });
  }

  const { statusCode, data } = await postXsiamJson(cfg, meta.path, body, { fetchImpl });
  const comp = summarizeCompleteness(operation, body, data);
  const rawSerialized = JSON.stringify(data?.reply ?? data ?? {});
  const truncated = rawSerialized.length > 400000;
  return {
    platform: 'XSIAM',
    executionMode: 'REST_API',
    operation,
    category: meta.category,
    apiBaseUrl: cfg.baseUrl,
    statusCode,
    ...comp,
    truncated,
    cuCostNotice: meta.cuCost,
    observedAt: new Date().toISOString(),
    reply: data?.reply ?? data ?? {}
  };
}
