import {qrSummaryPage} from '../edge-extension/qrSummaryPage.mjs';
import {alertsView} from './alerts-view.mjs';
import {qrRpc} from './qr-rpc.mjs';
import {edge,retryRead} from './edge.mjs';
import { sites } from './session.mjs';

export function activeSpace(url){
 const u=new URL(url);
 const match=u.pathname.match(/^\/s\/([a-zA-Z0-9_-]+)\/app\//);
 if(!match||u.protocol!=='https:'||!u.hostname.endsWith('.your-domain.example.com'))return null;
 return u.origin+'/s/'+match[1];
}
import {extensionCommand} from './extension-bridge.mjs';
export async function spaces({browserSource}={}){
 if(browserSource==='edge_extension')return extensionCommand({operation:'elastic_spaces'});
 const browser=await edge();
 return [...new Set(browser.contexts()[0].pages().map(p=>activeSpace(p.url())).filter(Boolean))];
}
export async function remote(site,spaceUrl) {
  let origin = new URL(sites[site]).origin;
  const close=async()=>{};
  async function selectTab(attempt=0){
  const browser=await edge();
  const candidates=browser.contexts()[0]?.pages().filter(page => {
    if(page.isClosed()||page.url().includes('siemInventory='))return false;
    const url = new URL(page.url());
    if(site==='elk'&&spaceUrl)return activeSpace(page.url())===spaceUrl;
    return (url.origin === origin || (site==='qr' && url.origin==='https://qradar-internal.your-domain.example.com')) && (site === 'qr' ? url.pathname.endsWith('/QRadar.jsp') : url.pathname.startsWith('/s/bms/app/'));
  });
  return candidates?.[attempt%candidates.length];
  }
  let tab=await selectTab();
  if (!tab) {
    await close();
    throw Error('SIEM_TAB_REQUIRED');
  }
  origin = new URL(tab.url()).origin;
  async function call(path,options={}){
    if(options.method&&options.method!=='GET'&&!path.endsWith('/internal/search/es')&&!path.includes('/internal/search/esql_async'))return request(path,options);
    return retryRead(async attempt=>{
      if(attempt||tab.isClosed()){
        const next=await selectTab(attempt);
        if(!next)throw Error('SIEM_TAB_REQUIRED');
        tab=next;
      }
      let timer;
      try{
        return await Promise.race([request(path,options),new Promise((_,reject)=>{
          timer=setTimeout(()=>reject(Error('SIEM_TIMEOUT')),28000);
        })]);
      }finally{clearTimeout(timer)}
    });
  }
  async function request(path, options = {}) {
    if(site==='elk'&&spaceUrl){
      if(activeSpace(tab.url())!==spaceUrl)throw Error('ELASTIC_SPACE_CHANGED');
      path=path.replace(/^\/s\/bms\//,new URL(spaceUrl).pathname+'/');
    }
    const result = await tab.evaluate(async ({origin,path,options}) => {
      const url = new URL(path, origin);
      if (location.origin !== origin || url.origin !== origin) throw Error('ORIGIN_CHANGED');
      for (const [key,value] of Object.entries(options.params || {})) url.searchParams.set(key,value);
      const headers = {Accept:'application/json', ...options.headers};
      if (options.data) {
        headers['Content-Type'] = 'application/json';
        headers['kbn-xsrf'] = 'siem-mcp';
        headers['x-elastic-internal-origin'] = 'Kibana';
      }
      const response = await fetch(url, {
        method:options.method || 'GET', headers, body: JSON.stringify(options.data),
        redirect:'manual', signal:AbortSignal.timeout(25000)
      });
      const json = response.headers.get('content-type')?.includes('json');
      return {status:response.status, range:response.headers.get('content-range'), data:json && response.ok ? await response.json() : undefined};
    }, {origin,path,options});
    if (!result.status || result.status === 401) throw Error('LOGIN_REQUIRED');
    if (result.status >= 400) throw Error(site + '_HTTP_' + result.status);
    if (result.data === undefined) throw Error('EXPECTED_JSON_CHECK_LOGIN');
    if (options.includeRange) return {rows:result.data,range:result.range};
    return result.data;
  }
  async function recentEvents(id,limit) {
    if (site !== 'qr' || !Number.isSafeInteger(id) || id <= 0) throw Error('OFFENSE_ID_REQUIRED');
    const result=await tab.evaluate(qrSummaryPage,{origin,id});
    if(!result?.times)throw Error('OFFENSE_NOT_CONFIRMED');
    const {events}=await qrRpc(tab,'EventViewer.getTopEventsTable',id,result.times,limit);
    return {id,source:'QRadar summary HTML + JSON-RPC',summary:result.summary,endTime:Number(result.times[1]),events};
  }
  if(site==='qr')call.qrTab=tab;
  if(site==='elk')call.alertsView=args=>retryRead(async attempt=>{tab=await selectTab(attempt);if(!tab)throw Error('SIEM_TAB_REQUIRED');return alertsView(tab,spaceUrl,args)});
  return {call,close,recentEvents,tab};
}




