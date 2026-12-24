import {surveyCases,hspContext,hspCaseControls} from './hspSurvey.mjs';
import {runHspCase} from './hspCase.mjs';
import {alertRequest} from './alertRequest.mjs';
import {hiveMutation} from './hiveMutation.mjs';
import {configuredSites, hostPattern, discoverTabs} from './sites.mjs';
const bridge = 'http://127.0.0.1:43149';
const elastic = new Set(['https://ssd.your-domain.example.com', 'https://bms.your-domain.example.com']);
const qradar = new Set(['https://qradar-aeon.your-domain.example.com', 'https://qradar-vdsc.your-domain.example.com']);
const alerts = '/app/security/alerts';
const captures = new Map();
const xsiamOrigin='https://your-xsiam.xdr.sg.paloaltonetworks.com';
let xsiamHeaders;
chrome.webRequest.onBeforeSendHeaders.addListener(({requestHeaders})=>{
  const names=['x-csrf-token','x-xsrf-token','x-requested-with','version','timezone','timeoffset'];
  const headers=Object.fromEntries(requestHeaders.filter(({name})=>names.includes(name.toLowerCase()))
    .map(({name,value})=>[name.toLowerCase(),value]));
  if(headers['x-csrf-token'])xsiamHeaders=headers;
},{urls:[xsiamOrigin+'/api/webapp/*']},['requestHeaders']);

chrome.webRequest.onBeforeRequest.addListener(details => {
  const capture = captures.get(details.tabId);
  if (!capture || details.method !== 'POST' || new URL(details.url).href.split('?')[0] !== capture.url) return;
  try {
    const decoder=new TextDecoder();
    const text=details.requestBody.raw.map(part=>decoder.decode(part.bytes,{stream:true})).join('')+decoder.decode();
    capture.seen=true;
    const view=alertRequest(JSON.parse(text),capture);
    if(view)capture.resolve(view);
  } catch { /* Other Kibana requests may use a different payload. */ }
}, {urls: ["https://*/*"]}, ['requestBody']);

function safeUrl(raw) {
  try { return raw ? new URL(raw) : null; } catch { return null; }
}
function classifyHttpError(status, payload, isJson) {
  const detail = payload?.attributes?.error ?? payload?.body?.error ?? payload?.error ?? payload;
  const cause = detail?.root_cause?.[0] ?? detail?.caused_by ?? detail;
  const message = [cause?.reason, detail?.reason, detail?.message, payload?.message, payload?.error]
    .filter(v => typeof v === 'string').join(' ');
  const serverMessage = message.split(/[\r\n]/)[0]
    .replace(/(?:authorization|cookie|bearer|password|api[-_]?key|token|secret)\b.*/ig, '[redacted]')
    .replace(/https?:\/\/\S+|[\w.-]+@[\w.-]+|[\w-]{32,}/g, '[redacted]')
    .trim().slice(0, 320);
  let reason = isJson ? 'json_error' : 'non_json_error';
  if (/elastic-api-version/i.test(message)) reason = 'api_version_required';
  else if (/unknown query \[kql\]/i.test(message)) reason = 'kql_unsupported';
  else if (/no mapping found.*kibana\.alert\.uuid.*sort/i.test(message)) reason = 'uuid_sort_unmapped';
  else if (/failed to parse (?:date|field.*timestamp)/i.test(message)) reason = 'invalid_date';
  else if (/kbn-xsrf|xsrf token/i.test(message)) reason = 'xsrf';
  else if (/cross.origin|invalid origin|origin.*not allowed/i.test(message)) reason = 'origin_rejected';
  else if (/validation|unknown key|unexpected field/i.test(message)) reason = 'validation';
  const type = typeof cause?.type === 'string' && /^[a-z_]{1,64}$/.test(cause.type) ? cause.type : undefined;
  return {status, reason, type, serverMessage:serverMessage || undefined};
}
function elasticRequestHeaders(isSearch, extra = {}) {
  const headers = {Accept:'application/json', ...extra};
  if (isSearch) Object.assign(headers, {
    'Content-Type':'application/json',
    'kbn-xsrf':'siem-mcp',
    'x-elastic-internal-origin':'Kibana',
    'elastic-api-version':'1'
  });
  return headers;
}
async function tabsFor(origin, pathname) {
  const tabs = await chrome.tabs.query({url:hostPattern(origin)});
  return tabs.filter(tab => {
    const url = safeUrl(tab.url);
    return url && url.origin===origin && (url.pathname === pathname || (pathname==='/issues'&&url.pathname==='/issues/')) && !url.searchParams.has('siemInventory');
  });
}

import {hiveQueryPage} from './hiveQueryPage.mjs';
import {hspQueryPage} from './hspQueryPage.mjs';

import {withHiveReader} from './hiveReader.mjs';
const linkedCases=new Map();
const requestProgress = new Map();
chrome.runtime.onMessage.addListener((message, sender) => {
  const progress = requestProgress.get(message?.siemRequestId);
  if (progress?.tabId === undefined || sender.id !== chrome.runtime.id ||
      sender.tab?.id !== progress.tabId || sender.frameId !== 0) return;
  const stages = ['script_injection','script_started','http_fetch','http_headers','response_body'];
  if (stages.indexOf(message.stage) > stages.indexOf(progress.stage)) progress.stage = message.stage;
});

async function run(job, progress) {
  if(job.operation==='hsp_query'&&job.scope==='alert_detail'&&job.tenantId){
    const caseId=linkedCases.get(job.tenantId+'/'+job.recordId);
    if(caseId){
      try{return await executeJob(job,progress);}
      catch(error){
        if(!['HSP_REQUEST_NOT_OBSERVED','HSP_TENANT_VIEW_REQUIRED','HSP_TAB_REQUIRED'].includes(error.message))throw error;
      }
      const fresh=await run({...job,scope:'case_alerts',recordId:caseId,limit:200},progress).catch(()=>null);
      const record=fresh?.rows?.find(row=>(row.alert_id??row.id??row._id)===job.recordId);
      if(record)return {scope:'alert_detail',source:'case_alerts',partial:true,caseId,tenantId:job.tenantId,record};
      throw Error('HSP_LINKED_ALERT_NOT_VERIFIED');
    }
  }
  return executeJob(job,progress);
}
async function executeJob(job,progress) {
  if(job.operation==='hsp_case')return runHspCase(job);
  if(job.operation==='hive_query'||job.operation==='hsp_query'){
    const hive=job.operation==='hive_query';
    const origin=hive?'https://sirpmain.your-domain.example.com':'https://hsp.your-domain.example.com';
    const caseView=['cases_api','case_alerts'].includes(job.scope);
    const hints=[];
    if(!hive&&(caseView||job.scope==='dashboard')){
      const sources=await chrome.tabs.query({url:origin+'/*'});
      const results=await Promise.allSettled(sources.filter(tab=>!tab.discarded&&!tab.frozen).map(tab=>
        Promise.race([chrome.scripting.executeScript({target:{tabId:tab.id},func:hspContext}),
          new Promise(resolve=>setTimeout(()=>resolve([]),3500))])));
      for(const result of results)if(result.status==='fulfilled'&&result.value[0]?.result)hints.push(result.value[0].result);
    }
    const path=hive?'/index.html':caseView?'/operations/cases':'/operations/alerts';
    const tabs=(await chrome.tabs.query({url:origin+'/*'})).filter(tab=>{
      if(!tab.url||tab.discarded)return false;
      const current=new URL(tab.url).pathname.replace(/\/$/,'');
      if(!hive&&job.scope==='dashboard')return !current||/^\/dashboard(s)?(\/|$)/.test(current);
      return current===path;
    });
    if(!hive&&job.scope==='dashboard'){
      const sources=await chrome.tabs.query({url:origin+'/*'});
      if(!sources.length)throw Error('HSP_TAB_REQUIRED');
      const destinations=new Set(['/overview',...hints.flatMap(h=>h.dashboards??[])]);
      const rendered=data=>data?.dashboardEvidence&&(data.charts.length||data.tables.some(table=>table.rows.length));
      const checked=[];
      async function inspect(tab,background=false){
        const [out]=await chrome.scripting.executeScript({target:{tabId:tab.id},
          func:hspQueryPage,args:[{...job,background}]}).catch(()=>[]);
        const result=out?.result;
        for(const link of result?.links??[]){
          if(/^\/[\w/-]+$/.test(link.path)&&!/logout|delete|signout/i.test(link.path))destinations.add(link.path);
        }
        return result;
      }
      for(const tab of sources.filter(t=>!t.discarded&&!t.frozen)){
        const data=await Promise.race([inspect(tab),new Promise(resolve=>setTimeout(()=>resolve(null),1500))]);
        if(rendered(data))return data;
      }
      destinations.add('/operations/cases');
      destinations.add('/dashboard');
      destinations.add('/');
      const dashboardDeadline=Date.now()+32500;
      for(const path of destinations){
        if(checked.length>=5||Date.now()>dashboardDeadline)break;
        const temp=await chrome.tabs.create({windowId:sources[0].windowId,url:origin+path,active:false});
        try{
          let partial;
          for(let i=0;i<(path==='/overview'?28:12)&&Date.now()<dashboardDeadline;i++){
            await new Promise(resolve=>setTimeout(resolve,500));
            const current=await chrome.tabs.get(temp.id);
            if(current.status!=='complete'||!current.url)continue;
            if(new URL(current.url).origin!==origin)break;
            const data=await inspect(temp,!current.active);
            if(rendered(data))return {...data,view:'background'};
            if(data?.dashboardEvidence)partial=data;
          }
          if(partial)return {...partial,view:'background',partial:true,reason:'HSP_CHARTS_NOT_RENDERED'};
          checked.push(path);
        }finally{
          const current=await chrome.tabs.get(temp.id).catch(()=>null);
          if(current&&!current.active)await chrome.tabs.remove(temp.id).catch(()=>{});
        }
      }
      return {scope:'dashboard',verified:false,checked,reason:'HSP_DASHBOARD_NOT_RENDERED'};
    }
    let backgroundFallback=false;
    if(!hive&&!caseView&&tabs.length&&['alerts_api','alert_stats','alert_detail'].includes(job.scope)){
      const usableTabs=tabs.filter(tab=>!tab.frozen);
      const ordered=(usableTabs.length?usableTabs:tabs).slice().sort((a,b)=>Number(b.active)-Number(a.active));
      const ambiguous=tabs.length>1&&!tabs.some(tab=>tab.active);
      let lastError='EDGE_EXTENSION_TAB_REQUEST_FAILED';
      for(const selected of ordered){
        progress.tabId=selected.id;
        progress.stage='script_injection';
        const [out]=await Promise.race([
          chrome.scripting.executeScript({target:{tabId:selected.id},func:hspQueryPage,args:[job]}),
          new Promise(resolve=>setTimeout(()=>resolve([]),6000))
        ]).catch(()=>[]);
        if(out?.result&&!out.result.error)return ambiguous?{...out.result,ambiguous:true,openTabs:tabs.length}:out.result;
        if(out?.result?.error){
          lastError=out.result.error;
          if(lastError!=='HSP_REQUEST_NOT_OBSERVED')throw Error(lastError);
        } else {
          lastError='HSP_ALERTS_BOARD_UNRESPONSIVE';
        }
      }
      if(lastError==='HSP_ALERTS_BOARD_UNRESPONSIVE'&&!job.tenantId)backgroundFallback=true;
      else throw Error(lastError);
    }
    if(!hive&&(caseView||backgroundFallback||(!tabs.length&&['alerts_api','alert_stats','alert_detail'].includes(job.scope)))){
      const signedInTabs=await chrome.tabs.query({url:origin+'/*'});
      if(!signedInTabs.length)throw Error('HSP_TAB_REQUIRED');
      const missingTenant=job.tenantId&&!hints.some(h=>h.ids?.includes(job.tenantId));
      if(caseView&&((job.assignedToMe&&!job.tenantId)||(missingTenant&&job.scope!=='case_alerts'))){
        // The Alerts page loads the tenant directory separately from Cases.
        const directory=await chrome.tabs.create({windowId:signedInTabs[0].windowId,url:origin+'/operations/alerts',active:false});
        try{
          for(let i=0;i<12;i++){
            await new Promise(resolve=>setTimeout(resolve,500));
            const tab=await chrome.tabs.get(directory.id);
            if(tab.status!=='complete'||!tab.url)continue;
            if(new URL(tab.url).origin!==origin)break;
            const [out]=await chrome.scripting.executeScript({target:{tabId:tab.id},func:hspContext,args:[!tab.active]}).catch(()=>[]);
            if(out?.result)hints.push(out.result);
            if(job.tenantId?out?.result?.ids?.includes(job.tenantId):out?.result?.directoryObserved)break;
          }
        }finally{
          const current=await chrome.tabs.get(directory.id).catch(()=>null);
          if(current&&!current.active)await chrome.tabs.remove(directory.id).catch(()=>{});
        }
      }
      if(job.tenantId&&!caseView&&job.scope!=='alert_detail')throw Error('HSP_TENANT_VIEW_REQUIRED');
      const tab=await chrome.tabs.create({windowId:signedInTabs[0].windowId,url:origin+path,active:false});
      try{
        for(let attempt=0;attempt<32;attempt++){
          await new Promise(resolve=>setTimeout(resolve,500));
          const current=await chrome.tabs.get(tab.id);
          if(current.status!=='complete'||!current.url)continue;
          if(new URL(current.url).origin!==origin)throw Error('HSP_LOGIN_REQUIRED');
          const [out]=await chrome.scripting.executeScript({target:{tabId:tab.id},
            func:caseView?surveyCases:hspQueryPage,args:[{...job,tenantHints:hints.flatMap(h=>h.ids??[])}]});
          if(out?.result&&!out.result.error){
            const report=out.result;
            if(caseView&&report.tenantId){
              const caseId=report.scope==='case_alerts'?report.recordId:report.detail?.id??report.detail?.case_id;
              const alerts=report.scope==='case_alerts'?report.rows:report.alertSample;
              for(const alert of alerts??[]){
                const id=alert.alert_id??alert.id??alert._id;
                if(caseId&&id)linkedCases.set(report.tenantId+'/'+id,caseId);
              }
              while(linkedCases.size>500)linkedCases.delete(linkedCases.keys().next().value);
            }
            if(job.assignedToMe&&!job.tenantId){
              report.directoryObserved=Boolean(report.directoryObserved||hints.some(h=>h.directoryObserved));
              report.coverage=report.viewVerified?'all_tenants':report.directoryObserved?'observed_directory':'observed_tenants_only';
              if(!report.viewVerified||report.uncheckedTenants?.length){
                report.observedTotal=report.total;
                report.total=null;
              }
            }
            const key=report.caseNumber??report.detail?.id??report.detail?.case_id??report.detail?.caseId;
            if(key&&!current.active){
              const inspect=async(open=false)=> (await chrome.scripting.executeScript({
                target:{tabId:tab.id},func:hspCaseControls,args:[String(key),open,report.tenantId,report.detail.title??'']
              }).catch(()=>[]))[0]?.result;
              let controls;
              for(let attempt=0;attempt<3;attempt++){
                if((await chrome.tabs.get(tab.id)).active)break;
                controls=await inspect(true);
                if(controls?.detailPath||controls?.opened||controls?.fields?.length||controls?.actions?.length)break;
                await new Promise(resolve=>setTimeout(resolve,400));
              }
              // Use the documented case route only for the verified API detail ID.
              if(!controls?.opened&&!controls?.detailPath&&!controls?.fields?.length&&!controls?.actions?.length&&
                  /^(?:c_[\w-]+|\d+)$/.test(key)&&report.detail.tenant_id===report.tenantId){
                controls={detailPath:'/operations/cases/'+encodeURIComponent(key)+'?tenant_id='+encodeURIComponent(report.tenantId)};
              }
              report.formSurvey={state:'CASE_LINK_NOT_RENDERED'};
              if(controls?.fields?.length||controls?.actions?.length)report.formSurvey=controls;
              if((controls?.detailPath||controls?.opened)&&!(await chrome.tabs.get(tab.id)).active){
                if(controls.detailPath)await chrome.tabs.update(tab.id,{url:origin+controls.detailPath});
                report.formSurvey={state:'FORM_NOT_RENDERED'};
                for(let i=0;i<20;i++){
                  await new Promise(resolve=>setTimeout(resolve,450));
                  const data=await inspect();
                  if(data?.state)report.formSurvey=data;
                  if(data?.actions?.length||data?.fields?.length){
                    report.formSurvey=data;
                    const severity=data.fields?.find(field=>field.isSeverity);
                    if(severity){
                      report.severityAccess.control=severity;
                      break;
                    }
                  }
                }
              }
            }
            if(report.severityAccess){
              const access=report.severityAccess;
              const flags=[access.canEditSeverity,access.canUpdateSeverity,access.can_edit_severity,access.can_update_severity,...Object.values(access.permissions??{})];
              access.apiPermission=flags.includes(false)?'denied':flags.includes(true)?'allowed':'unknown';
              const control=report.formSurvey?.fields?.find(field=>field.isSeverity);
              if(control)access.control=control;
              access.uiState=control?(control.disabled||control.readOnly?'locked':'enabled'):'unverified';
            }
            return {...report,view:caseView?'background case survey':'background default filters'};
          }
          if(out?.result?.error&&out.result.error!=='HSP_REQUEST_NOT_OBSERVED')throw Error(out.result.error);
        }
        throw Error('HSP_REQUEST_NOT_OBSERVED');
      }finally{
        const current=await chrome.tabs.get(tab.id).catch(()=>null);
        if(current&&!current.active)await chrome.tabs.remove(tab.id).catch(()=>{});
      }
    }
    if(!tabs.length)throw Error(hive?'THEHIVE_TAB_REQUIRED':'HSP_TAB_REQUIRED');
    if(!hive&&job.tenantId){
      for(const tab of tabs){
        const [out]=await chrome.scripting.executeScript({target:{tabId:tab.id},
          func:hspQueryPage,args:[job]});
        if(out?.result&&!out.result.error)return out.result;
        if(out?.result?.error&&out.result.error!=='HSP_REQUEST_NOT_OBSERVED')throw Error(out.result.error);
      }
      throw Error('HSP_REQUEST_NOT_OBSERVED');
    }
    if(hive)return withHiveReader(tabs,async tab=>{
      const [out]=await chrome.scripting.executeScript({target:{tabId:tab.id},world:'MAIN',func:hiveQueryPage,args:[job]});
      if(!out?.result||out.result.error)throw Error(out?.result?.error??'THEHIVE_QUERY_FAILED');
      return out.result;
    });
    const usableTabs=tabs.filter(tab=>!tab.frozen);
    const ordered=(usableTabs.length?usableTabs:tabs).slice().sort((a,b)=>Number(b.active)-Number(a.active));
    const ambiguous=tabs.length>1&&!tabs.some(tab=>tab.active);
    let lastError='EDGE_EXTENSION_TAB_REQUEST_FAILED';
    for(const selected of ordered){
      progress.tabId=selected.id;
      progress.stage='script_injection';
      const [out]=await Promise.race([
        chrome.scripting.executeScript({target:{tabId:selected.id},func:hspQueryPage,args:[job]}),
        new Promise(resolve=>setTimeout(()=>resolve([]),6000))
      ]).catch(()=>[]);
      if(out?.result&&!out.result.error)return ambiguous?{...out.result,ambiguous:true,openTabs:tabs.length}:out.result;
      if(out?.result?.error){
        lastError=out.result.error;
        if(lastError!=='HSP_REQUEST_NOT_OBSERVED')throw Error(lastError);
      } else {
        lastError='HSP_ALERTS_BOARD_UNRESPONSIVE';
      }
    }
    throw Error(lastError);
  }
  if(job.operation==='thehive_alerts'){
    const origin='https://sirpmain.your-domain.example.com';
    const candidates=(await tabsFor(origin,'/index.html')).filter(tab=>{
      const url=safeUrl(tab.url);
      return url&&!tab.discarded&&/^#!\/(?:alerts\/?|alert\/list\/?)(?:\?|$)/i.test(url.hash);
    });
    if(!candidates.length)throw Error('THEHIVE_ALERTS_TAB_REQUIRED');
    const usable=candidates.filter(tab=>!tab.frozen).sort((a,b)=>Number(b.active)-Number(a.active));
    if(!usable.length)throw Error('THEHIVE_ALERTS_TAB_FROZEN');
    const tab=usable[0];
    const ambiguous=candidates.length>1&&!candidates.some(t=>t.active);
    const [result]=await Promise.race([
      chrome.scripting.executeScript({target:{tabId:tab.id},func:hiveAlertPage}),
      new Promise((_,reject)=>setTimeout(()=>reject(Error('THEHIVE_ALERTS_TAB_UNRESPONSIVE')),6500))
    ]);
    if((await chrome.tabs.get(tab.id)).url!==tab.url)throw Error('THEHIVE_TAB_CHANGED');
    const page=result?.result;
    if(!page?.ready||page.loading)throw Error('THEHIVE_ALERTS_TABLE_UNAVAILABLE');
    return {origin:new URL(tab.url).origin,page:page.activePage,declaredTotal:page.declaredTotal,
      visibleRows:page.rows.length,alerts:page.rows.slice(0,job.limit),more:!page.nextDisabled||page.rows.length>job.limit,
      ...(ambiguous?{ambiguous:true,openTabs:candidates.length}:{})};
  }
  progress.stage = 'tab_discovery';
  const openTabs=await chrome.tabs.query({url:['https://*/app/*','https://*/s/*','https://*/console/qradar/*','https://*/index.html*']});
  const discovered=discoverTabs(openTabs);
  const configured=[...discovered,...await configuredSites()];
  const elasticHosts=new Set([...elastic,...configured.filter(site=>site.platform==='elastic').map(site=>site.origin)]);
  const qradarHosts=new Set([...qradar,...configured.filter(site=>site.platform==='qradar').map(site=>site.origin)]);
  if(job.operation==='session_status'){
    const registered=await Promise.all(configured.map(async site=>({...site,permitted:await chrome.permissions.contains({origins:[hostPattern(site.origin)]})})));
    const origins=[...new Set([...elasticHosts,...qradarHosts,...discovered.map(site=>site.origin),xsiamOrigin,'https://sirpmain.your-domain.example.com','https://hsp.your-domain.example.com'])];
    const tabs=await Promise.all(origins.map(async origin=>({origin,tabs:(await chrome.tabs.query({url:hostPattern(origin)})).filter(tab=>tab.url&&new URL(tab.url).origin===origin).length})));
    const extensionVersion=chrome.runtime.getManifest().version;
    return tabs.map(tab=>({...tab,extensionVersion,...registered.find(site=>site.origin===tab.origin),targets:discovered.filter(site=>site.origin===tab.origin).map(site=>site.target)}));
  }
  if(job.operation==='elastic_spaces'){
    const spaces=new Set();
    for(const origin of elasticHosts)for(const tab of await chrome.tabs.query({url:hostPattern(origin)})){
      const u=safeUrl(tab.url);
      if(!u)continue;
      const match=u.pathname.match(/^(\/s\/[\w-]+)?\/app\//);
      if(u.origin===origin&&match&&!u.searchParams.has('siemInventory'))spaces.add(origin+(match[1]||''));
    }
    return [...spaces];
  }

  if(job.operation==='thehive_inventory'){
    const origin='https://sirpmain.your-domain.example.com';
    const [tab]=await tabsFor(origin,'/index.html');
    if(!tab||tab.discarded)throw Error('THEHIVE_TAB_REQUIRED');
    if(!/^[\w-]{8,80}$/.test(job.routeId))throw Error('CASE_IDENTITY_INVALID');
    const expected=origin+'/index.html#!/case/'+encodeURIComponent(job.routeId)+'/alerts';
    const page=await chrome.tabs.create({windowId:tab.windowId,active:false,url:expected});
    const target={tabId:page.id};
    const rows=new Map();
    let total,pagesRead=0,previous;
    try{
      for(let i=0;i<64;i++){
        await new Promise(resolve=>setTimeout(resolve,750));
        const current=await chrome.tabs.get(page.id);
        if(current.url!==expected)continue;
        const [execution]=await chrome.scripting.executeScript({target,func:hiveAlertPage}).catch(()=>[]);
        const state=execution?.result;
        if(!state?.ready||state.loading||!Number.isInteger(state.declaredTotal)||state.activePage===previous)continue;
        if(total!==undefined&&total!==state.declaredTotal)throw Error('ALERT_INVENTORY_TOTAL_CHANGED');
        total=state.declaredTotal;
        pagesRead++;
        for(const row of state.rows)if(!rows.has(row.alertId))rows.set(row.alertId,{...row,page:pagesRead});
        if(rows.size>=total||state.nextDisabled)break;
        previous=state.activePage;
        const [advance]=await chrome.scripting.executeScript({target,func:expected=>{
          if(location.href!==expected)return false;
          const next=document.querySelector('ul.pagination li.pagination-next:not(.disabled) a');
          if(!next)return false;
          next.click();
          return true;
        },args:[expected]});
        if(!advance?.result)break;
      }
      if(total===undefined)throw Error('ALERT_INVENTORY_TOTAL_UNVERIFIED');
      return {totalAlerts:total,alerts:[...rows.values()],pagesRead,inventoryComplete:rows.size===total};
    }finally{await chrome.tabs.remove(page.id).catch(()=>{});}
  }
  if(job.operation==='thehive_mutation'){
    const tabs=await tabsFor('https://sirpmain.your-domain.example.com','/index.html');
    const [tab]=tabs.filter(t=>!t.discarded&&!t.frozen).sort((a,b)=>Number(b.active)-Number(a.active));
    if(!tab)throw Error('THEHIVE_TAB_REQUIRED');
    const {kind,value,task,expected}=job;
    progress.tabId=tab.id;
    progress.stage='script_injection';
    const [execution]=await chrome.scripting.executeScript({target:{tabId:tab.id},world:'MAIN',func:hiveMutation,args:[{kind,value,task,expected}]});
    if(!execution?.result?.ok)throw Error(execution?.result?.error||'THEHIVE_WRITE_UNCERTAIN');
    return (kind==='merge_alerts'||kind==='preview_alerts')?execution.result:{ok:true};
  }
  if(job.operation==='thehive_read'){
    const tabs=await tabsFor('https://sirpmain.your-domain.example.com','/index.html');
    const methods={hiveSearchPage,hiveResolveOwner,hiveReadOwner};
    if(job.method==='hiveSearchPage'&&!/^\/api\/case(?:\/task|\/artifact)?\/_search\?range=\d+-\d+$/.test(job.input?.url??''))throw Error('INVALID_OPERATION');
    const func=job.method==='ready'?()=>Boolean(window.angular?.element(document.querySelector('[ng-app]')||document.documentElement)?.injector?.()?.get?.('$http')):methods[job.method];
    if(typeof func!=='function'||(job.method!=='ready'&&!Object.hasOwn(methods,job.method)))throw Error('INVALID_OPERATION');
    return withHiveReader(tabs,async tab=>{
      if(job.method==='ready')return true;
      const [execution]=await chrome.scripting.executeScript({target:{tabId:tab.id},world:'MAIN',func,args:[job.input]});
      if(execution?.result===undefined)throw Error('EDGE_EXTENSION_TAB_REQUEST_FAILED');
      return execution.result;
    });
  }
  if(job.operation==='xsiam_post'||job.operation==='xsiam_stream'){
    progress.stage='tab_selection';
    const [tab]=await tabsFor(xsiamOrigin,'/issues');
    if(!tab||tab.discarded)throw Error('EDGE_EXTENSION_TAB_UNAVAILABLE');
    if(tab.frozen)throw Error('EDGE_EXTENSION_TAB_FROZEN');
    if(!xsiamHeaders){
      const background=await chrome.tabs.create({windowId:tab.windowId,active:false,url:xsiamOrigin+'/dashboard'});
      try{
        for(let i=0;i<20&&!xsiamHeaders;i++)await new Promise(resolve=>setTimeout(resolve,500));
      }finally{await chrome.tabs.remove(background.id).catch(()=>{});}
    }
    if(!xsiamHeaders)throw Error('XSIAM_SESSION_IDLE');
    const target={tabId:tab.id};
    progress.tabId=tab.id;
    progress.stage='script_injection';
    if(job.operation==='xsiam_stream'){
      const [execution]=await chrome.scripting.executeScript({target,func:xsiamStream,args:[{headers:xsiamHeaders,threadId:job.threadId,prompt:job.prompt}]});
      return execution?.result;
    }
    const endpoint=new URL(job.path,xsiamOrigin);
    if(endpoint.origin!==xsiamOrigin||!['/api/webapp/xql/start_investigation','/api/webapp/get_single_execution_data','/api/webapp/get_view_def','/api/v1/agentix/chat/conversations','/api/v1/agentix/chat/conversations/run'].includes(endpoint.pathname))throw Error('INVALID_OPERATION');
    const [execution]=await chrome.scripting.executeScript({target,func:async ({origin,path,data,headers})=>{
      if(location.origin!==origin)return {error:'ORIGIN_CHANGED'};
      const signal=AbortSignal.timeout(25000);
      try{
        const response=await fetch(path,{method:'POST',headers:{...headers,'Content-Type':'application/json'},body:JSON.stringify(data),redirect:'manual',signal});
        if(response.type==='opaqueredirect'||response.status===401||(response.status>=300&&response.status<400)){
          return {error:'EDGE_EXTENSION_LOGIN_REQUIRED',resetHeaders:true,status:response.status};
        }
        if(!response.ok){
          const text=await response.text().catch(()=>'');
          const detail=text.replace(/(?:authorization|cookie|bearer|password|api[-_]?key|token|secret)\b.*/ig,'[redacted]')
            .replace(/https?:\/\/\S+|[\w.-]+@[\w.-]+|[\w-]{32,}/g,'[redacted]').replace(/\s+/g,' ').trim().slice(0,220);
          return {error:'WEB_HTTP_'+response.status,resetHeaders:response.status===403,status:response.status,detail:detail||undefined};
        }
        return {data:await response.json()};
      }catch(error){
        if(signal.aborted)return {error:'EDGE_EXTENSION_FETCH_TIMEOUT'};
        return {error:error instanceof SyntaxError?'EDGE_EXTENSION_INVALID_JSON':'EDGE_EXTENSION_FETCH_FAILED'};
      }
    },args:[{origin:xsiamOrigin,path:endpoint.href,data:job.data,headers:xsiamHeaders}]});
    if(execution?.result?.resetHeaders)xsiamHeaders=undefined;
    if(!execution?.result||execution.result.error){
      throw Object.assign(Error(execution?.result?.error??'EDGE_EXTENSION_TAB_REQUEST_FAILED'),
        {diagnostic:{stage:progress.stage,status:execution?.result?.status,serverMessage:execution?.result?.detail}});
    }
    return execution.result.data;
  }
  if(job.operation==='hsp_board'){
    const origin='https://hsp.your-domain.example.com';
    const path='/operations/alerts';
    progress.stage='tab_selection';
    const candidates=[...await tabsFor(origin,path),...await tabsFor(origin,path+'/')]
      .filter(tab=>!tab.discarded&&!tab.frozen).sort((a,b)=>Number(b.active)-Number(a.active));
    if(!candidates.length){
      const [source]=await chrome.tabs.query({url:origin+'/*'});
      if(!source)throw Error('HSP_TAB_REQUIRED');
      const temp=await chrome.tabs.create({windowId:source.windowId,url:origin+path,active:false});
      try{
        for(let i=0;i<16;i++){
          await new Promise(resolve=>setTimeout(resolve,500));
          const current=await chrome.tabs.get(temp.id);
          if(current.status!=='complete'||!current.url)continue;
          if(safeUrl(current.url)?.origin!==origin)throw Error('HSP_LOGIN_REQUIRED');
          progress.stage='script_injection';
          const [out]=await Promise.race([
            chrome.scripting.executeScript({target:{tabId:temp.id},func:hspBoard,args:[origin+path]}),
            new Promise(resolve=>setTimeout(()=>resolve([]),5000))
          ]).catch(()=>[]);
          if(out?.result?.rows&&(out.result.rows.length||i===15))return {...out.result,view:'background'};
        }
        throw Error('HSP_ALERTS_BOARD_NOT_READY');
      }finally{
        const current=await chrome.tabs.get(temp.id).catch(()=>null);
        if(current&&!current.active)await chrome.tabs.remove(temp.id).catch(()=>{});
      }
    }
    let error='EDGE_EXTENSION_TAB_REQUEST_FAILED';
    for(const tab of candidates){
      progress.tabId=tab.id;
      progress.stage='script_injection';
      const [execution]=await Promise.race([
        chrome.scripting.executeScript({target:{tabId:tab.id},func:hspBoard,args:[origin+path]}),
        new Promise(resolve=>setTimeout(()=>resolve([]),6000))
      ]).catch(()=>[]);
      if(execution?.result?.rows)return execution.result;
      error=execution?.result?.error??'HSP_ALERTS_BOARD_UNRESPONSIVE';
    }
    throw Error(error);
  }
  if(job.operation==='xsiam_grid') {
    const origin=xsiamOrigin;
    const [tab]=await tabsFor(origin,'/issues');
    if(!tab||tab.discarded)throw Error('EDGE_EXTENSION_TAB_UNAVAILABLE');
    const gridArgs=[{fullScan:Boolean(job.fullScan),maxRows:job.maxRows}];
    const [execution]=await chrome.scripting.executeScript({target:{tabId:tab.id},world:'MAIN',func:xsiamGrid,args:gridArgs});
    if(job.refresh){
      const before=execution?.result;
      if(!before?.filter)throw Error('ISSUES_FILTER_UNVERIFIED');
      const page=await chrome.tabs.create({windowId:tab.windowId,url:tab.url,active:false});
      try{
        for(let attempt=0;attempt<60;attempt++){
          await new Promise(resolve=>setTimeout(resolve,750));
          const current=await chrome.tabs.get(page.id);
          if(current.status!=='complete')continue;
          if(current.url!==tab.url)throw Error('ISSUES_FILTER_CHANGED');
          const [out]=await chrome.scripting.executeScript({target:{tabId:page.id},world:'MAIN',func:xsiamGrid,args:gridArgs});
          if(!out?.result?.rows||out.result.filter!==before.filter)continue;
          const [live]=await chrome.scripting.executeScript({target:{tabId:tab.id},world:'MAIN',func:xsiamGrid,args:[{fullScan:false}]});
          if(live?.result?.filter!==before.filter||(await chrome.tabs.get(tab.id)).url!==tab.url)throw Error('ISSUES_FILTER_CHANGED');
          return out.result;
        }
        throw Error('ISSUES_REFRESH_UNVERIFIED');
      }finally{await chrome.tabs.remove(page.id).catch(()=>{});}
    }
    if(!execution?.result)throw Error('EDGE_EXTENSION_TAB_REQUEST_FAILED');
    return execution.result;
  }
  const {origin, prefix} = job;
  const isElastic = job.platform !== 'qradar' && elasticHosts.has(origin) && /^(?:\/s\/[\w-]+)?$/.test(prefix);
  const isQr = job.platform !== 'elastic' && qradarHosts.has(origin) && prefix === '';
  if (!isElastic && !isQr) throw Error('EDGE_EXTENSION_SOURCE_UNSUPPORTED');
  progress.stage = 'site_permission';
  if(!await chrome.permissions.contains({origins:[hostPattern(origin)]}))throw Error('EDGE_EXTENSION_SITE_PERMISSION_REQUIRED');
  if (job.operation === 'elastic_api') {
    if (!isElastic) throw Error('EDGE_EXTENSION_SOURCE_UNSUPPORTED');
    return readElasticApi(job,progress);
  }
  progress.stage = 'tab_selection';
  const pathname = isElastic ? prefix + alerts : '/console/qradar/jsp/QRadar.jsp';
  const tabs = await tabsFor(origin, pathname);
  if(isElastic&&!tabs.length)tabs.push(...await tabsFor(origin,prefix+'/app/discover'));
  if(job.operation==='qr_recent_list'&&isQr){
    const tab=tabs.find(t=>t.id===job.tabId&&!t.discarded);
    if(!tab)throw Error('EDGE_EXTENSION_TAB_UNAVAILABLE');
    const [out]=await chrome.scripting.executeScript({target:{tabId:tab.id},world:'MAIN',func:qrRpcPage,args:[{origin,method:'Sem.getMostRecentOffensesList',limit:job.limit}]});
    if(!out?.result?.offenses)throw Error(out?.result?.error||'QR_LIST_UNAVAILABLE');
    return out.result.offenses.slice(0,job.limit);
  }
  if(!tabs.length&&job.operation!=='capture'){
    tabs.push(...openTabs.filter(tab=>{
      const u=safeUrl(tab.url);
      if(!u||tab.discarded)return false;
      if(u.origin!==origin||u.searchParams.has('siemInventory'))return false;
      return isQr?u.pathname.startsWith('/console/qradar/'):u.pathname.startsWith(prefix+'/app/');
    }));
  }
  // An authenticated page on the same origin can send an API request to the target Space.
  // The route allowlist below still validates the target Space, independently of the page.
  if (isElastic && (job.operation === 'request' || (job.operation === 'tabs' && job.requestContext))) {
    const known = new Set(tabs.map(tab => tab.id));
    tabs.push(...openTabs.filter(tab => {
      if (known.has(tab.id)) return false;
      const url = safeUrl(tab.url);
      return url && url.origin === origin && /^(?:\/s\/[\w-]+)?\/app\//.test(url.pathname) &&
        !url.searchParams.has('siemInventory');
    }));
  }
  if (!tabs.length) throw Error('EDGE_EXTENSION_TAB_REQUIRED');
  if (job.operation === 'tabs') return tabs.map(({id, url, active, discarded, frozen}) => ({id, url, active, discarded, frozen}));
  if(job.operation==='qr_ariel'&&isQr){
    const selected=tabs.find(tab=>tab.id===job.tabId);
    if(!selected||selected.discarded)throw Error('EDGE_EXTENSION_TAB_UNAVAILABLE');
    if(typeof job.query!=='string'||!/^select\s/i.test(job.query)||!/\bfrom\s+(events|flows)\b/i.test(job.query)||/[;]|--|\/\*|\binto\b/i.test(job.query))throw Error('AQL_SELECT_REQUIRED');
    const [execution]=await chrome.scripting.executeScript({target:{tabId:selected.id},func:qrArielPage,args:[{origin,query:job.query,limit:job.limit,page:job.page}]});
    if(!execution?.result||execution.result.error)throw Error(execution?.result?.error??'AQL_ROWS_UNAVAILABLE');
    return execution.result;
  }

  if (job.operation === 'capture' && isElastic) {
    const url = new URL(job.url);
    if (url.origin !== origin || url.pathname !== pathname || !tabs.some(tab => tab.id === job.tabId)) throw Error('EDGE_EXTENSION_TAB_CHANGED');
    const tab = await chrome.tabs.create({windowId:tabs.find(item => item.id === job.tabId).windowId, active:false, url:'about:blank'});
    let timer;
    try {
      const captured = new Promise((resolve, reject) => {
        captures.set(tab.id, {url:origin + prefix + '/internal/bsearch', ...job.range, resolve});
        timer = setTimeout(() => reject(Error(captures.get(tab.id)?.seen?'ELASTIC_ALERTS_QUERY_NOT_MATCHED':'ELASTIC_ALERTS_BSEARCH_NOT_SEEN')), 55000);
      });
      const [view] = await Promise.all([captured, chrome.tabs.update(tab.id, {url:url.href})]);
      for (let attempt = 0; attempt < 8; attempt++) {
        const [result] = await chrome.scripting.executeScript({target:{tabId:tab.id}, func:expected => {
          if (location.origin + location.pathname !== expected) return null;
          const text = document.body?.innerText ?? '';
          const match = text.match(/([\d,]+)\s+alerts\s+Alerts by name/i) ?? text.match(/Showing\s+([\d,]+)\s+alerts/i);
          return match ? Number(match[1].replaceAll(',', '')) : null;
        }, args:[origin + pathname]}).catch(() => []);
        if (result?.result != null) return {...view, uiTotal:result.result};
        await new Promise(resolve => setTimeout(resolve, 750));
      }
      return view;
    } finally {
      captures.delete(tab.id);
      clearTimeout(timer);
      await chrome.tabs.remove(tab.id).catch(() => {});
    }
  }

  if (job.operation === 'qr_close_offense' && isQr) {
    const selected = tabs.find(tab => tab.id === job.tabId);
    if (!selected || selected.discarded) throw Error('EDGE_EXTENSION_TAB_UNAVAILABLE');
    if (!['reasons','preview','close','add_note'].includes(job.mode)) throw Error('QR_CLOSE_MODE_INVALID');
    if (job.mode !== 'reasons' && (!Number.isSafeInteger(job.offenseId) || job.offenseId < 1)) throw Error('OFFENSE_ID_REQUIRED');
    if (job.mode === 'close' && (!Number.isSafeInteger(job.closeReasonId) || job.closeReasonId < 1)) throw Error('CLOSE_REASON_ID_REQUIRED');
    const [execution] = await chrome.scripting.executeScript({
      target:{tabId:selected.id},
      func:qrCloseOffensePage,
      args:[{origin,mode:job.mode,offenseId:job.offenseId,closeReasonId:job.closeReasonId,closeNote:job.closeNote??''}]
    });
    if (!execution?.result) throw Error('QR_CLOSE_UNAVAILABLE');
    return execution.result;
  }
  if (job.operation === 'qr_close_probe' && isQr) {
    const selected = tabs.find(tab => tab.id === job.tabId);
    if (!selected || selected.discarded) throw Error('EDGE_EXTENSION_TAB_UNAVAILABLE');
    if (!Number.isSafeInteger(job.offenseId) || job.offenseId < 1) throw Error('OFFENSE_ID_REQUIRED');
    const [execution] = await chrome.scripting.executeScript({
      target:{tabId:selected.id},
      func:qrCloseProbePage,
      args:[{origin,id:job.offenseId}]
    });
    if (!execution?.result) throw Error('QR_CLOSE_PROBE_UNAVAILABLE');
    return execution.result;
  }
  if (job.operation === 'qr_recent_events' && isQr) {
    const selected = tabs.find(tab => tab.id === job.tabId);
    if (!selected || selected.discarded) throw Error('EDGE_EXTENSION_TAB_UNAVAILABLE');
    if (!Number.isSafeInteger(job.offenseId) || job.offenseId < 1) throw Error('OFFENSE_ID_REQUIRED');
    const id = job.offenseId;
    const target = {tabId:selected.id};
    const [summary] = await chrome.scripting.executeScript({target,func:qrSummaryPage,args:[{origin,id}]});
    const sample = summary?.result;
    if (!sample?.times) throw Error('OFFENSE_NOT_CONFIRMED');
    const [events] = await chrome.scripting.executeScript({target,world:'MAIN',func:qrRpcPage,
      args:[{origin,id,times:sample.times,limit:job.limit,method:'EventViewer.getTopEventsTable'}]});
    if (!events?.result || events.result.error) throw Error(events?.result?.error ?? 'QR_NO_EVENTS_TABLE');
    return {id,source:'QRadar summary HTML + JSON-RPC',summary:sample.summary,endTime:Number(sample.times[1]),events:events.result.events};
  }
  if (['qr_open_page','qr_all_page'].includes(job.operation) && isQr) {
    const selected = tabs.find(tab => tab.id === job.tabId);
    if (!selected || selected.discarded) throw Error('EDGE_EXTENSION_TAB_UNAVAILABLE');
    if (!Number.isSafeInteger(job.number) || job.number < 1 || (job.searchId && !/^[a-f0-9-]{36}$/i.test(job.searchId))) throw Error('QR_WEB_INVALID_PAGE');
    const [execution] = await chrome.scripting.executeScript({
      target:{tabId:selected.id},
      func:qrOpenPage,
      args:[{origin,number:job.number,searchId:job.searchId,includeClosed:job.operation==='qr_all_page'}]
    });
    if (!execution?.result) throw Error('QR_WEB_PAGE_UNAVAILABLE');
    return execution.result;
  }
  const url = new URL(job.path, origin);
  const method = job.options?.method ?? 'GET';
  const route = url.pathname.slice(prefix.length);
  const ruleSelector = [...url.searchParams];
  const readRule = route === '/api/detection_engine/rules' && ruleSelector.length === 1 &&
    ['id','rule_id'].includes(ruleSelector[0][0]) && !!ruleSelector[0][1].trim() &&
    !job.options?.params && !job.options?.data;
  const allowed = isElastic && url.pathname.startsWith(prefix + '/') && (
    method === 'POST' && /^\/internal\/search\/(?:es|esql_async(?:\/[\w%=-]+)?)$/.test(route) ||
    method === 'GET' && (readRule || /^\/api\/data_views(?:\/data_view\/[\w%-]+)?$/.test(route))
  ) || isQr && method === 'GET' && /^\/api\/siem\/offenses(?:\/\d+)?$/.test(url.pathname);
  if (job.operation !== 'request' || !allowed || url.origin !== origin) throw Error('EDGE_EXTENSION_REQUEST_UNSUPPORTED');
  const selected = tabs.find(tab => tab.id === job.tabId);
  if (!selected) throw Error('EDGE_EXTENSION_TAB_CHANGED');
  if (selected.discarded) throw Error('EDGE_EXTENSION_TAB_DISCARDED');
  if (selected.frozen) throw Error('EDGE_EXTENSION_TAB_FROZEN');
  progress.tabId = selected.id;
  progress.stage = 'script_injection';
  const isSearch = isElasticSearch(job);
  const [execution] = await chrome.scripting.executeScript({target:{tabId:selected.id}, func:async (expectedOrigin, expectedPath, target, options, timeoutMs, requestId, isSearch) => {
    const report = stage => chrome.runtime.sendMessage({siemRequestId:requestId, stage}).catch(() => {});
    void report('script_started');
    if (location.origin !== expectedOrigin || location.pathname !== expectedPath) return {error:'EDGE_EXTENSION_TAB_CHANGED'};
    const endpoint = new URL(target);
    for (const [key, value] of Object.entries(options.params ?? {})) endpoint.searchParams.set(key, value);
    const headers = {Accept:'application/json'};
    if (options.headers?.Range) headers.Range = options.headers.Range;
    if (options.data || isSearch) Object.assign(headers, {'Content-Type':'application/json', 'kbn-xsrf':'siem-mcp', 'x-elastic-internal-origin':'Kibana', ...(isSearch ? {'elastic-api-version':'1'} : {})});
    const signal = AbortSignal.timeout(timeoutMs);
    try {
      void report('http_fetch');
      const response = await fetch(endpoint, {method:options.method ?? 'GET', headers, body:options.data !== undefined ? JSON.stringify(options.data) : undefined, redirect:'manual', signal});
      void report('http_headers');
      if (response.type === 'opaqueredirect' || response.status === 401 || (response.status >= 300 && response.status < 400)) {
        return {status:response.status, loginRequired:true};
      }
      const isJson = Boolean(response.headers.get('content-type')?.includes('json'));
      if (!response.ok) {
        const payload = isJson ? await response.json().catch(() => null) : null;
        return {status:response.status, isJson, errorPayload:payload};
      }
      if (isJson) void report('response_body');
      return {status:response.status, range:response.headers.get('content-range'),
        data:isJson ? await response.json() : undefined};
    } catch (error) {
      if (signal.aborted) return {error:isSearch ? 'EDGE_EXTENSION_SEARCH_FETCH_TIMEOUT' : 'EDGE_EXTENSION_FETCH_TIMEOUT'};
      return {error:error instanceof SyntaxError ? 'EDGE_EXTENSION_INVALID_JSON' : 'EDGE_EXTENSION_FETCH_FAILED'};
    }
  }, args:[origin, new URL(selected.url).pathname, url.href, job.options ?? {}, isSearch ? elasticFetchMs : 25000, job.id, isSearch]}).catch(error => {
    const message = String(error?.message ?? '');
    if (/missing host permission|cannot access contents|cannot access page/i.test(message))
      throw Error('EDGE_EXTENSION_SCRIPT_ACCESS_DENIED');
    if (/frame.*(?:removed|detached)|no frame|tab.*closed|no tab|context.*invalidated/i.test(message))
      throw Error('EDGE_EXTENSION_TAB_CHANGED');
    throw Error('EDGE_EXTENSION_SCRIPT_EXECUTION_FAILED');
  });
  const result = execution?.result;
  if (!result) throw Error('EDGE_EXTENSION_TAB_REQUEST_FAILED');
  if (result.error) throw Error(result.error);
  progress.stage = 'script_result';
  if (result.status >= 400 && !result.loginRequired) {
    return classifyHttpError(result.status, result.errorPayload, result.isJson);
  }
  return result;
}

async function readElasticApi(job,progress) {
  const {origin,prefix,options = {}} = job;
  const url = new URL(job.path,origin);
  const method = options.method ?? 'GET';
  const route = url.pathname.slice(prefix.length);
  const selectors = [...url.searchParams];
  const isRule = route === '/api/detection_engine/rules' && selectors.length === 1 &&
    ['id','rule_id'].includes(selectors[0][0]) && !!selectors[0][1].trim();
  const search = method === 'POST' && /^\/internal\/search\/(?:es|esql_async(?:\/[\w%=-]+)?)$/.test(route);
  const isIndexMeta = /^\/(?:api|internal)\/index_management\/(?:indices|data_streams)$/.test(route);
  const metadata = method === 'GET' && (isRule || isIndexMeta || /^\/api\/data_views(?:\/data_view\/[\w%-]+)?$/.test(route));
  if (url.origin !== origin || url.username || url.password || url.hash ||
      !url.pathname.startsWith(prefix + '/') || options.params ||
      (!search && !metadata) || (metadata && options.data !== undefined) ||
      (!isRule && selectors.length)) throw Error('EDGE_EXTENSION_REQUEST_UNSUPPORTED');
  const headers = elasticRequestHeaders(search);
  const signal = AbortSignal.timeout(search ? elasticFetchMs : 20000);
  try {
    progress.stage = 'worker_http_fetch';
    const response = await fetch(url,{method,headers,credentials:'include',redirect:'manual',signal,
      body:search ? JSON.stringify(options.data) : undefined});
    progress.stage = 'worker_http_headers';
    if (response.type === 'opaqueredirect' || response.status === 401 ||
        (response.status >= 300 && response.status < 400)) {
      return {status:response.status,loginRequired:true};
    }
    const json = Boolean(response.headers.get('content-type')?.includes('json'));
    if (!response.ok) {
      // Classify locally. Raw gateway pages and Elasticsearch messages can contain sensitive values.
      const payload = json ? await response.json().catch(() => null) : null;
      return classifyHttpError(response.status, payload, json);
    }
    if (!json) return {status:response.status};
    progress.stage = 'worker_response_body';
    return {status:response.status,data:await response.json()};
  } catch (error) {
    if (signal.aborted) throw Error(search ? 'EDGE_EXTENSION_SEARCH_FETCH_TIMEOUT' : 'EDGE_EXTENSION_FETCH_TIMEOUT');
    throw Error(error instanceof SyntaxError ? 'EDGE_EXTENSION_INVALID_JSON' : 'EDGE_EXTENSION_FETCH_FAILED');
  }
}

// Leave time for result delivery within the 100s bridge deadline.
function isElasticSearch(job) {
  return ['request','elastic_api'].includes(job.operation) && job.platform === 'elastic' && job.path?.startsWith((job.prefix || '') + '/internal/search/');
}
const elasticFetchMs = 45000;
let polling = false;
async function poll() {
  if (polling) return;
  polling = true;
  try {
    const {token} = await chrome.storage.local.get('token');
    if (!token) return;
    const headers = {Authorization:`Bearer ${token}`, 'X-Siem-Version':chrome.runtime.getManifest().version,'X-Siem-Elastic-Api':'1'};
    // Cover most of the 30s alarm interval to avoid 15s idle gaps when a tool call arrives.
    for (let index = 0; index < 22; index++) {
      const response = await fetch(bridge + '/next', {method:'POST', headers,signal:AbortSignal.timeout(5000)});
      if (response.status === 204) {
        await new Promise(resolve => setTimeout(resolve, 1200));
        continue;
      }
      if (!response.ok) break;
      const job = await response.json();
      let result;
      let timer;
      const started = Date.now();
      const progress = {stage:'worker_start'};
      requestProgress.set(job.id,progress);
      const timeout = new Promise((_,reject) => {
        const limit = {hsp_query:50000,capture:70000,qr_open_page:35000,qr_all_page:35000,qr_recent_events:50000,qr_ariel:85000,xsiam_grid:65000,xsiam_post:45000,xsiam_stream:45000,thehive_mutation:40000,thehive_read:55000,thehive_inventory:65000};
        const search = isElasticSearch(job);
        const isBulkMerge = job.operation==='thehive_mutation'&&(job.kind==='merge_alerts'||job.kind==='preview_alerts');
        const ms = search ? elasticFetchMs + 7000 : isBulkMerge ? 90000 : job.operation==='hsp_case'?82000:job.operation==='hive_query'?35000:limit[job.operation] ?? 28000;
        const code = search ? 'EDGE_EXTENSION_SEARCH_WORKER_TIMEOUT'
          : job.operation === 'elastic_api' ? 'EDGE_EXTENSION_API_WORKER_TIMEOUT'
          : job.operation === 'request' ? 'EDGE_EXTENSION_TAB_WORKER_TIMEOUT'
          : 'EDGE_EXTENSION_' + job.operation.toUpperCase() + '_TIMEOUT';
        timer = setTimeout(() => reject(Error(code)), ms);
      });
      const keepAlive = setInterval(() => chrome.runtime.getPlatformInfo(), 15000);
      try { result = {ok:true, value:await Promise.race([run(job,progress),timeout])}; }
      catch (error) {
        const knownCode = /^[A-Z0-9_]+$/.test(error?.message ?? '');
        const exceptionCode = error?.name === 'ReferenceError' ? 'EDGE_EXTENSION_WORKER_REFERENCE_ERROR'
          : error?.name === 'TypeError' ? 'EDGE_EXTENSION_WORKER_TYPE_ERROR' : 'EDGE_EXTENSION_REQUEST_FAILED';
        result = {ok:false, error:knownCode ? error.message : exceptionCode,
          diagnostic:{...error?.diagnostic,stage:progress.stage,elapsedMs:Date.now()-started}};
      } finally {
        clearTimeout(timer);
        requestProgress.delete(job.id);
      }
      try {
        const path = bridge + '/result/' + job.id;
        const body = JSON.stringify(result);
        // A repeated delivery uses the same job ID. It never runs the operation again.
        for (let attempt = 0; attempt < 2; attempt++) {
          const response = await fetch(path, {method:'POST', headers, body,signal:AbortSignal.timeout(5000)}).catch(() => null);
          if (response && (response.ok || response.status < 500)) break;
        }
      } finally {
        clearInterval(keepAlive);
      }
      index = 0;
    }
  } catch { /* The MCP server can be offline between sessions. */ }
  finally { polling = false; }
}

chrome.alarms.onAlarm.addListener(poll);
chrome.storage.onChanged.addListener(poll);
async function reconnect() {
  if (!await chrome.alarms.get('siem-mcp')) await chrome.alarms.create('siem-mcp', {periodInMinutes:0.5});
  await poll();
}
chrome.runtime.onStartup.addListener(reconnect);
chrome.runtime.onInstalled.addListener(reconnect);
void reconnect();
import {qrOpenPage} from './qr-open.mjs';
import {qrSummaryPage} from './qrSummaryPage.mjs';
import {qrCloseProbePage} from './qrCloseProbePage.mjs';
import {qrCloseOffensePage} from './qrCloseOffensePage.mjs';
import {qrRpcPage} from './qrRpcPage.mjs';
import {hspBoard} from './hspBoard.mjs';
import {xsiamGrid} from './xsiamGrid.mjs';
import {xsiamStream} from './xsiamStream.mjs';
import {hiveSearchPage} from './hiveSearchPage.mjs';
import {hiveResolveOwner} from './hiveResolveOwner.mjs';
import {hiveReadOwner} from './hiveReadOwner.mjs';
import {qrArielPage} from './qrArielPage.mjs';
import {hiveAlertPage} from './hiveAlertPage.mjs';

