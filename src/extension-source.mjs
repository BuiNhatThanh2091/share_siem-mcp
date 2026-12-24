import {createHash, randomUUID} from 'node:crypto';
import {describeAlertsTabs,timedUrl} from './alerts-view.mjs';
import {extensionCommand} from './extension-bridge.mjs';

function safeUrl(raw) {
  try { return raw ? new URL(raw) : null; } catch { return null; }
}
export async function extensionSource(platform, target) {
  const address = new URL(target);
  const origin = address.origin;
  const prefix = address.pathname.replace(/\/$/, '');
  if (address.protocol !== 'https:' || address.username || address.password || address.search || address.hash) throw Error('EDGE_EXTENSION_INVALID_TARGET');
  const elastic = platform === 'elastic';
  const qr = platform === 'qradar';
  if (elastic ? !/^(?:\/s\/[\w-]+)?$/.test(prefix) : !qr || prefix) throw Error('EDGE_EXTENSION_INVALID_TARGET');
  const send = (operation, args = {}) => extensionCommand({operation, platform, origin, prefix, ...args});
  const listTabs = (args = {}) => send('tabs', args);
  const usable = tab => !tab.discarded && !tab.frozen;
  const pickElasticTab = async () => {
    const candidates = await listTabs({requestContext:true});
    const sameOrigin = candidates.filter(t => {
      const u = safeUrl(t.url);
      return usable(t) && u && u.origin === origin && /^(?:\/s\/[\w-]+)?\/app\//.test(u.pathname);
    });
    const inPrefix = sameOrigin.filter(t => safeUrl(t.url)?.pathname.startsWith(prefix + '/app/'));
    return inPrefix.find(t => t.active) ?? inPrefix[0] ?? sameOrigin.find(t => t.active) ?? sameOrigin[0];
  };
  const elasticTabAllowed = (route, options = {}) => {
    if (!route.startsWith(prefix + '/')) return false;
    const sub = route.slice(prefix.length);
    const method = options.method ?? 'GET';
    if (method === 'POST') return /^\/internal\/search\/(?:es|esql_async(?:\/[\w%=-]+)?)$/.test(sub);
    return method === 'GET' && (sub === '/api/detection_engine/rules' || /^\/api\/data_views(?:\/data_view\/[\w%-]+)?$/.test(sub));
  };
  let preferTab = false;
  const tabs = qr ? await listTabs() : [];
  const selected = tabs.find(tab => tab.active && usable(tab)) ?? tabs.find(usable);
  if (qr && !selected) throw Error('EDGE_EXTENSION_TAB_UNAVAILABLE');
  const call = async (path, options = {}) => {
    const route = new URL(path, origin).pathname;
    const endpoint = route.endsWith('/api/data_views') ? 'data_views'
      : route.includes('/api/data_views/data_view/') ? 'data_view'
      : route.endsWith('/api/detection_engine/rules') ? 'detection_rule'
      : route.includes('/internal/search/') ? 'elastic_search' : 'siem_read';
    const annotate = error => Object.assign(error,{details:{...error.details,endpoint}});
    let result, fallback, fallbackReason;
    try {
      if (elastic && preferTab && elasticTabAllowed(route, options)) {
        const tab = await pickElasticTab();
        if (!tab) throw Error('EDGE_EXTENSION_TAB_UNAVAILABLE');
        result = await send('request',{path,options,tabId:tab.id});
      } else {
        result = elastic ? await send('elastic_api',{path,options})
          : await send('request',{path,options,tabId:selected.id});
      }
    } catch (error) {
      // Self-signed/local TLS or worker-level network blocks can fail in the Service Worker
      // even when the user's open Kibana tab works. Fall back once to a usable same-origin tab.
      if (elastic && error?.message === 'EDGE_EXTENSION_FETCH_FAILED' && elasticTabAllowed(route, options)) {
        try {
          const tab = await pickElasticTab();
          if (tab) {
            result = await send('request',{path,options,tabId:tab.id});
            preferTab = true;
            fallback = 'TAB_AFTER_FETCH_FAILED';
          } else {
            error.details = {...error.details, fallback:'NO_MATCHING_TAB'};
            throw annotate(error);
          }
        } catch (tabError) {
          if (tabError === error) throw tabError;
          error.details = {...error.details, fallback:/^[A-Z0-9_]+$/.test(tabError?.message ?? '') ? tabError.message : 'TAB_FALLBACK_FAILED'};
          throw annotate(error);
        }
      } else {
        throw annotate(error);
      }
    }
    // Some gateways accept the Kibana page origin only. Retry a read once on a usable Kibana tab of the same origin.
    if (elastic && route === prefix + '/internal/search/es' && result.status === 400 &&
        ['non_json_error','origin_rejected','xsrf','api_version_required'].includes(result.reason)) {
      try {
        const tab = await pickElasticTab();
        if (tab) {
          const page = await send('request',{path,options,tabId:tab.id});
          if (page.status >= 200 && page.status < 300 && page.data !== undefined) result = page;
          else if (page.loginRequired || !page.status || page.status === 401 || (page.status >= 300 && page.status < 400)) {
            fallback = 'TAB_LOGIN_REQUIRED';
          } else {
            fallback = 'TAB_HTTP_' + page.status;
            fallbackReason = page.reason;
          }
        } else fallback = 'NO_MATCHING_TAB';
      } catch (error) {
        fallback = /^[A-Z0-9_]+$/.test(error?.message ?? '') ? error.message : 'TAB_FALLBACK_FAILED';
      }
    }
    const httpError = code => annotate(Object.assign(Error(code),{details:{
      stage:'http_response',status:result.status,reason:result.reason,type:result.type,serverMessage:result.serverMessage,fallback,fallbackReason
    }}));
    if (result.loginRequired || !result.status || result.status === 401 || (result.status >= 300 && result.status < 400)) throw httpError('EDGE_EXTENSION_LOGIN_REQUIRED');
    if (result.status >= 400) throw httpError(`${platform === 'elastic' ? 'elk' : 'qr'}_HTTP_${result.status}`);
    if (result.data === undefined) throw httpError('EDGE_EXTENSION_EXPECTED_JSON');
    return options.includeRange ? {rows:result.data, range:result.range} : result.data;
  };
  if (qr) {
    call.qrOrigin = origin;
    call.recentList = limit=>send('qr_recent_list',{tabId:selected.id,limit});
    call.qrOpenPage = (number,searchId,includeClosed) => send(includeClosed?'qr_all_page':'qr_open_page',{tabId:selected.id,number,searchId});
  }
  if (qr) call.recentEvents = (offenseId,limit=10) => send('qr_recent_events',{tabId:selected.id,offenseId,limit});
  if (qr) call.closeProbe = offenseId => send('qr_close_probe',{tabId:selected.id,offenseId});
  if (qr) call.closeOffense = args => send('qr_close_offense',{tabId:selected.id,...args});
  if (qr) call.ariel = (query,page,limit) => send('qr_ariel',{tabId:selected.id,query,page,limit});
  if (elastic) call.alertTabs = async sourceTabs => describeAlertsTabs((sourceTabs ?? await listTabs()).filter(t=>safeUrl(t.url)?.pathname === prefix + '/app/security/alerts').map(({url,active})=>({url,visible:active})));
  call.alertsView = async args => {
    const tabs = await listTabs();
    const views = await call.alertTabs(tabs);
    const activeView = views.findIndex(view=>view.visible);
    const index = args.alertsTab ?? (activeView >= 0 ? activeView : 0);
    const source = views[index]?.url;
    const selected = tabs.find(tab=>tab.url===source&&tab.active)??tabs.find(tab=>tab.url===source);
    if (!selected) throw Error('ELASTIC_ALERTS_TAB_REQUIRED');
    const url = new URL(args.inheritTime && args.status === 'view' ? selected.url : timedUrl(selected.url, args.from, args.to, args.status));
    if (args.inheritTime) {
      const original = new URL(selected.url).searchParams.get('timerange');
      if (original) url.searchParams.set('timerange', original);
      else url.searchParams.delete('timerange');
    }
    url.searchParams.set('siemInventory', randomUUID());
    const {inheritTime, from, to} = args;
    const view = await send('capture', {url:url.href, tabId:selected.id, range:{inheritTime, from, to}});
    const query = JSON.stringify(view.query);
    return {...view, tab:index, tabs:views.length, ambiguous:args.alertsTab == null && views.length > 1 && views.filter(view=>view.visible).length !== 1,
      fingerprint:createHash('sha256').update(query).digest('hex').slice(0,16), excludesBuildingBlocks:query.includes('kibana.alert.building_block_type')};
  };
  return call;
}
