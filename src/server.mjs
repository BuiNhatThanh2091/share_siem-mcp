import {explainToolError} from './tool-errors.mjs';
import {runAuthenticated,waiting} from './login-flow.mjs';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import {hspActionSchema,runHspAction} from './hsp-actions.mjs';
import { existsSync } from 'node:fs';
import { connect, qradar, elastic, discover, languageSearch, searchDsl, listIndices } from './adapters.mjs';
import {alertsTabs} from './alerts-view.mjs';
import { remote, spaces } from './remote.mjs';
import {extensionSource} from './extension-source.mjs';
import { readFileSync } from 'node:fs';
import { backlog, inspectCase, searchCases, searchAlertsFiltered } from './cases.mjs';
import {traceWithHandles} from './proof.mjs';
import {history} from './history.mjs';
import {siemModeA,siemWorkloadSource,batchSchema} from './siem-mode-a.mjs';
import {modeA,workloadSource,schema as modeSchema} from './mode-a.mjs';
import { executeXsiamRestOperation, XSIAM_REST_OPERATIONS } from './xsiam-rest.mjs';
import {applyAutoExtensionDefaults,attachFallbackMeta,createBrowserSourceResolver,isExtensionUnusableError,shouldSkipExtensionProbe,supportsAutoCdpFallback} from './browser-source.mjs';
import {extensionCommand,isExtensionRecentlyActive,withExtensionPickupTimeout} from './extension-bridge.mjs';

if (existsSync('.env')) process.loadEnvFile('.env');
import {buildId,contractVersion,guided,guidedFailure,measure} from './guided.mjs';
const autoPickupMs=Number(process.env.SIEM_EXTENSION_PICKUP_MS||4500);
const autoNegativeTtlMs=Number(process.env.SIEM_EXTENSION_NEGATIVE_CACHE_MS||15000);
const browserSourceResolver=createBrowserSourceResolver({
  probe:()=>extensionCommand({operation:'session_status'},{pickupTimeoutMs:autoPickupMs}),
  isRecentlyActive:()=>isExtensionRecentlyActive(),
  hasToken:()=>/^[a-f0-9]{64}$/.test(process.env.SIEM_EXTENSION_TOKEN??''),
  negativeTtlMs:autoNegativeTtlMs
});
const server = new McpServer({name:'siem-mcp',version:'0.5.0'},{instructions:'Use soc_guide by mode and stage. Keep tenant, CID, source and requested scope. Browser tools prioritize edge_extension automatically and fall back to cdp only when the extension is unusable (unpaired/offline/bridge unavailable). For ELK/QRadar use siem_mode_a. Counts only autoTrace=false. XSIAM view uses xsiam_mode_a, Web XQL per new or changed cluster, at most one Agentic, concurrency 3. Continue independent IDs. Read thehive_investigate guide and live tags. Keep noibo separate. For ordinary cases begin then trace for each Reference on its original SIEM. Only skipTrace on explicit waiver. Fill keeps Open. Preview or close only on request. Never write without verified scope and evidence.'});
const limit = z.number().int().min(1).max(100).optional();
const minutes = z.number().int().min(1).max(1440).optional();
function register(name, description, inputSchema, run) {
  if (['siem_elastic','elastic_discover','elastic_kql','elastic_esql','elastic_search_dsl','elastic_indices','siem_qradar'].includes(name)) {
    inputSchema.browserSource = z.enum(['cdp','edge_extension']).optional();
    if (name==='siem_qradar') inputSchema.qradarOrigin = batchSchema.qradarOrigin;
    description += ' Defaults to edge_extension when available, falling back to cdp only if the extension is unusable. Pass browserSource to override.';
  }
  if (name==='siem_mode_a') description += ' Defaults to edge_extension when available (cdp fallback only if extension is unusable); for paired Edge inventory pass explicit spaceUrl or qradarOrigin and autoTrace=false.';
  if(['siem_mode_a','xsiam_mode_a','thehive_investigate','soc_guide','soc_hsp_case'].includes(name))
    inputSchema.responseProfile=z.enum(['legacy','guided']).optional();
  if(name.endsWith('_mode_a'))inputSchema.ifSnapshotId=z.string().length(64).optional().describe('Guided read only. Supply only when the full previous page is still available.');
  const supportsBrowserSource='browserSource' in inputSchema && name!=='soc_hsp_case';
  server.registerTool(name, {description, inputSchema}, async input => {
    const start=performance.now();
    const useGuide=input.responseProfile==='guided'&&process.env.SIEM_GUIDED!=='0';
    if(!useGuide)delete input.responseProfile;
    if(useGuide&&name.endsWith('_mode_a'))input.compact??=true;
    try {
      const source=name==='thehive_investigate'?workflow.source(input.investigationId)
        :name==='xsiam_mode_a'?workloadSource(input)
        :name==='siem_mode_a'?siemWorkloadSource(input)
        :undefined;
      if(source&&input.browserSource&&source!==input.browserSource)throw Error('WORKLOAD_SOURCE_CHANGED');
      if(source)input.browserSource=source;
      const restore=(name==='thehive_investigate'&&['begin','fill','fill_close'].includes(input.step))||['thehive_close_only','thehive_fill_close'].includes(name)||(name==='soc_thehive_inspect'&&input.operation==='inventory');
      const executeOnSource=async(targetSource,reqInput)=>{
        const hidden=targetSource!=='edge_extension'&&restore&&(await windows('status').catch(()=>null))?.visible===0;
        try {
          if (reqInput.qradarOrigin && targetSource !== 'edge_extension') throw Error('QRADAR_ORIGIN_REQUIRES_EDGE_EXTENSION');
          return targetSource==='edge_extension' ? await run(reqInput) : await runAuthenticated(name,reqInput,run);
        } finally {
          if(hidden&&!waiting())await windows('hide').catch(()=>{});
        }
      };
      let result;
      let fallbackInfo=null;
      const isAuto=supportsBrowserSource && !source && !input.browserSource && !shouldSkipExtensionProbe(name,input);
      if(isAuto){
        const allowCdpFallback=supportsAutoCdpFallback(name,input);
        const resolved=allowCdpFallback
          ? await browserSourceResolver.resolve({forceProbe:name==='session_status'})
          : {browserSource:'edge_extension'};
        if(resolved.browserSource==='edge_extension'){
          const extInput=applyAutoExtensionDefaults(name,input);
          try {
            result=allowCdpFallback
              ? await withExtensionPickupTimeout(autoPickupMs,()=>executeOnSource('edge_extension',extInput))
              : await executeOnSource('edge_extension',extInput);
          } catch (error) {
            if(!allowCdpFallback||!isExtensionUnusableError(error))throw error;
            const reason=String(error?.message||'EDGE_EXTENSION_NOT_CONNECTED');
            browserSourceResolver.markUnavailable(reason);
            fallbackInfo={fallbackFrom:'edge_extension',fallbackReason:reason};
            result=await executeOnSource('cdp',{...input,browserSource:'cdp'});
          }
        } else {
          fallbackInfo=resolved;
          result=await executeOnSource('cdp',{...input,browserSource:'cdp'});
        }
        result=attachFallbackMeta(result,fallbackInfo);
      } else {
        result=await executeOnSource(input.browserSource,input);
      }
      const text=JSON.stringify(useGuide?guided(name,input,result):result);
      measure(name,start,text,true);
      return {content:[{type:'text',text}]};
    } catch (error) {
      const code = diagnostic(error);
      const safe = /^[A-Za-z0-9_]+$/.test(code) ? code : 'SIEM_REQUEST_FAILED';
      const failure=explainToolError(safe,error?.details,performance.now()-start);
      const text=JSON.stringify(useGuide?{...guidedFailure(name,input,safe),diagnostic:failure}:{error:safe,diagnostic:failure});
      measure(name,start,text,false);
      return {isError:true,content:[{type:'text',text}]};
    }
  });
}
async function using(site, fn, args) {
  const client = await connect(site,args.spaceUrl,args.browserSource,args.qradarOrigin);
  try { return await fn(client.call, args); }
  finally { await client.close(); }
}
register('siem_xsiam','XSIAM REST. Read alerts, raw events or incidents. For XQL use xsiam_xql Web only.',{
  operation:z.enum(XSIAM_REST_OPERATIONS.filter(op=>op!=='run_xql_api')), issueIds:z.array(z.number().int().positive()).max(100).optional(),
  params:z.record(z.string(),z.unknown()).optional(), incidentId:z.string().optional(),
  hostname:z.string().optional()
},executeXsiamRestOperation);
register('siem_qradar','AEON or VDSC. Inventory falls back to Web OffenseList on REST 403. inventory: ISO from/to [from,to), timeField start_time by default, status all by default. Pass nextCursor as cursor. Also supports recent offenses, summary, events, or read-only close_probe (edge_extension only).',{
  operation:z.enum(['offenses','offense','events','inventory','close_probe']),
  from:z.string().datetime({offset:true}).optional(),to:z.string().datetime({offset:true}).optional(),
  timeField:z.enum(['start_time','last_updated_time','close_time']).optional(),
  status:z.enum(['all','open','closed','hidden']).optional(),
  cursor:z.number().int().nonnegative().optional(),id:z.number().int().positive().optional(),limit,minutes
},async args=>{
  const inventory=args.operation==='inventory';
  if (args.operation==='close_probe') return qrWeb(args);
  if (args.browserSource==='edge_extension')return inventory?using('qr',qradar,args):qrWeb(args);
  if(!inventory && process.env.SIEM_USE_PROFILE==='1' && !process.env.QRADAR_SEC) return qrWeb(args);
  try {
    return await using('qr',qradar,args);
  } catch (error) {
    if (inventory && /^qr_HTTP_/.test(error.message)) throw Error(error.message.toUpperCase());
    if (error.message!=='qr_HTTP_403') throw error;
    return qrWeb(args);
  }
});
const spaceUrl=z.string().url().optional();
register('elastic_spaces','List currently open Kibana spaces in the SIEM profile.',{browserSource:batchSchema.browserSource},spaces);
register('elastic_alerts_tabs','List Security Alerts tabs and URL controls by Space. Use alertsTab in siem_mode_a for a specific view.',{spaceUrl:spaceUrl.unwrap(),browserSource:batchSchema.browserSource},async ({spaceUrl,browserSource})=>{
  if(browserSource==='edge_extension'){
    const call=await extensionSource('elastic',spaceUrl);
    return (await call.alertTabs()).map(({url,...tab})=>tab);
  }
  const client=await remote('elk',spaceUrl);
  try{return (await alertsTabs(client.tab,spaceUrl)).map(({url,...tab})=>tab)}finally{await client.close()}
});
const viewsCache = new Map();
const VIEWS_TTL_MS = 5 * 60 * 1000;
register('siem_elastic','Raw index including building blocks. For Alerts UI counts use siem_mode_a. Use inventory with explicit spaceUrl, ISO from/to [from,to), status default all and nextCursor as cursor. views returns compact {id,title,timeFieldName} cached 5m (raw=true or refresh=true to bypass). Trace an alert by _id, or the latest open alert, in the original event index. Minutes on either side.',{
  spaceUrl,operation:z.enum(['views','alerts','trace','inventory']),
  from:z.string().datetime({offset:true}).optional(),to:z.string().datetime({offset:true}).optional(),
  status:z.enum(['all','open','acknowledged','closed']).optional(),
  cursor:z.array(z.union([z.number(),z.string()])).length(2).optional(),ancestorId:z.string().min(1).optional(),id:z.string().min(1).max(512).optional(),limit,minutes,
  raw:z.boolean().optional(),refresh:z.boolean().optional()
},async args=>{
  if(args.operation==='views'&&!args.raw){
    const key=`${args.browserSource??'cdp'}|${args.spaceUrl??''}`;
    const hit=viewsCache.get(key);
    if(!args.refresh&&hit&&Date.now()-hit.at<VIEWS_TTL_MS)return {...hit.data,cached:true};
    const data=await using('elk',elastic,args);
    viewsCache.set(key,{at:Date.now(),data});
    return data;
  }
  return using('elk',elastic,args);
});
register('siem_qradar_recent_events','Read the Last 10 Events table for a known AEON offense in the signed-in QRadar web session.',{
  id:z.number().int().positive(), browserSource:batchSchema.browserSource, qradarOrigin:batchSchema.qradarOrigin
},async ({id,browserSource,qradarOrigin})=>{
  if(browserSource==='edge_extension'){
    if(!qradarOrigin) throw Error('EDGE_EXTENSION_TARGET_REQUIRED');
    return (await extensionSource('qradar',qradarOrigin)).recentEvents(id);
  }
  const client = await remote('qr');
  try { return await client.recentEvents(id); }
  finally { await client.close(); }
});
const customer = z.string().trim().min(1).max(100);
const guides = {
  A: ['PROMPT_MODE_A_SOC.md'],
  B: ['PROMPT_MODE_B.md', 'INVESTIGATION.md', 'case-template.txt'],
  C: ['PROMPT_MODE_C.md'],
  general: ['GENERAL.md','MAPPING_NOTES.md']
};
register('soc_guide', 'Read the workflow for A investigation, B TheHive fill/close, C mentoring or general search.', {
  mode: z.enum(['A', 'B', 'C', 'general']),
  stage:z.enum(['start','evidence','record','resume','capabilities']).optional()
}, ({mode,stage}) => stage==='capabilities'?{buildId,contractVersion,profiles:['guided','legacy'],client:server.server.getClientVersion()?.name??'unknown',durableCases:Boolean(process.env.SIEM_ACCOUNT_SCOPE&&process.env.SIEM_CASE_TTL_SECONDS)}:stage?{
 mode,stage,prompt:readFileSync(new URL('../GUIDED.md',import.meta.url),'utf8').split(/^## /m).filter((s,i)=>!i||s.startsWith(mode+' ')||s.startsWith(stage+' ')).join('\n')
}:({
  mode,
  prompt: guides[mode].map(file => readFileSync(new URL('../' + file, import.meta.url), 'utf8')).join('\n\n')
}));

import {localCases} from './local-cases.mjs';
import {hunt} from './hunt.mjs';
register('soc_local_cases', 'Read-only Mode C library under Case_mau. List paths with optional path substring query or read a relative text file. Offset and limit are path counts for list and character counts for read.', {
  operation:z.enum(['list','read']), path:z.string().optional(), query:z.string().optional(),
  offset:z.number().int().nonnegative().optional(), limit:z.number().int().min(1).max(16000).optional()
}, a=>localCases({...a,limit:Math.min(a.limit??(a.operation==='list'?20:6000),a.operation==='list'?100:16000)}));
register('soc_hunt', 'Low-cost Mode C local mining index (SQLite hunt-index.sqlite, 0 LLM tokens for scan/rank/dedup). Operations: sync_local (index Case_mau headers as learned signatures), cursor (get incremental timestamps), ingest (store compact metadata cards), select (TF-IDF rarity + richness + skill gap + MMR diverse Top K, default 15, cooldown 24h), feedback (learned|skipped|more_like_this|weak_topic), stats.', {
  operation:z.enum(['sync_local','ingest','select','feedback','cursor','stats']),
  items:z.array(z.object({
    source:z.string().min(1).max(32),
    tenant:z.string().max(64).optional(),
    id:z.union([z.string().min(1).max(128),z.number().int().nonnegative()]),
    title:z.string().min(1).max(300),
    hint:z.string().max(300).optional(),
    tags:z.array(z.string().max(64)).max(20).optional(),
    tactics:z.array(z.string().max(64)).max(12).optional(),
    severity:z.union([z.number().min(0).max(4),z.string().max(24)]).optional(),
    status:z.string().max(32).optional(),
    verdict:z.string().max(48).optional(),
    alertCount:z.number().int().nonnegative().optional(),
    hasRawRef:z.boolean().optional(),
    hasDescription:z.boolean().optional(),
    hasCmdOrHash:z.boolean().optional(),
    isNoise:z.boolean().optional(),
    timestamp:z.union([z.string().max(64),z.number()]).optional()
  })).max(500).optional(),
  advanceCursor:z.boolean().optional(),
  topK:z.number().int().min(1).max(30).optional(),
  lambda:z.number().min(0.2).max(1).optional(),
  cooldownHours:z.number().min(0).max(720).optional(),
  sources:z.array(z.string().max(32)).max(10).optional(),
  tenant:z.string().max(64).optional(),
  source:z.string().max(32).optional(),
  id:z.union([z.string().min(1).max(128),z.number().int().nonnegative()]).optional(),
  itemKey:z.string().max(256).optional(),
  includeNoise:z.boolean().optional(),
  includeShown:z.boolean().optional(),
  markShown:z.boolean().optional(),
  feedback:z.enum(['learned','skipped','more_like_this','weak_topic']).optional(),
  applyToCluster:z.boolean().optional(),
  topic:z.string().max(64).optional(),
  note:z.string().max(500).optional()
}, hunt);

register('thehive_search', 'Use scope=alerts_tab with browserSource=edge_extension to read the current global Alerts page. Search TheHive cases by assignee, customer, status, tag, title and ISO interval [from,to). For alerts_search use customerTag (exact kH= filter), statuses (e.g. [New,Updated]) and autoPaginate=true to get deduplicated compact rows.', {
  assignee: customer.optional(), customer: customer.optional(), status: customer.optional(),browserSource:batchSchema.browserSource,
  tag: customer.optional(), customerTag: customer.optional(),
  statuses: z.array(customer).min(1).max(6).optional(),
  autoPaginate: z.boolean().optional(),
  maxPages: z.number().int().min(1).max(10).optional(),
  title: z.string().trim().min(1).optional(),
  timeField: z.enum(['createdAt','updatedAt']).optional(),
  from: z.string().datetime({offset:true}).optional(), to: z.string().datetime({offset:true}).optional(),
  offset: z.number().int().nonnegative().optional(), limit,
  scope:z.enum(['cases','alerts_tab','alerts_search','alert_detail','task_detail','task_logs','tasks','case_alerts','dashboards']).optional(),
  recordId:z.string().regex(/^[\w-]+$/).optional().describe('Internal alert/task ID for detail or logs. Use caseRecord.routeId for case_alerts or to scope tasks.'),
  search:z.string().trim().min(1).optional().describe('TheHive alert search expression for alerts_search')
}, args=>{
  if(!args.scope||args.scope==='cases'){
    if(args.search||args.recordId||args.customerTag||args.statuses||args.autoPaginate)throw Error('THEHIVE_SCOPE_REQUIRED');
    return searchCases(args);
  }
  if(args.browserSource!=='edge_extension')throw Error('EDGE_EXTENSION_REQUIRED');
  if(args.scope!=='alerts_tab'){
    const keys=['scope','browserSource'];
    if(args.scope==='alerts_search')keys.push('search','status','tag','customerTag','statuses','autoPaginate','maxPages');
    else if(args.scope==='tasks')keys.push('status','recordId');
    else if(args.scope==='dashboards')keys.push('search');
    else if(!args.recordId)throw Error('RECORD_ID_REQUIRED');
    else keys.push('recordId');
    if(['alerts_search','task_logs','tasks','case_alerts','dashboards'].includes(args.scope))keys.push('offset','limit');
    if(Object.keys(args).some(key=>!keys.includes(key)))throw Error('THEHIVE_FILTER_UNSUPPORTED');
    if(args.scope==='alerts_search'&&(args.customerTag||args.statuses||args.autoPaginate)){
      return searchAlertsFiltered(args);
    }
    return extensionCommand({...args,operation:'hive_query'});
  }
  if(Object.keys(args).some(key=>!['scope','browserSource','limit'].includes(key)))throw Error('ALERTS_TAB_USES_VIEW_FILTERS');
  return extensionCommand({operation:'thehive_alerts',limit:args.limit??20});
});

register('siem_trace','Trace one native ID for XSIAM, QRadar, Elastic or CrowdStrike (customer alias/CID and composite ID). QRadar/Elastic compare fresh evidence against scoped history. refresh=true forces fresh evidence. XSIAM direct detail is live. Paired Edge requires spaceUrl for Elastic or qradarOrigin for QRadar.',{
  browserSource:batchSchema.browserSource,qradarOrigin:batchSchema.qradarOrigin,
  spaceUrl,customer:customer.optional(),platform:z.enum(['xsiam','qradar','elastic','crowdstrike']),id:z.string().trim().min(1).max(512),
  workloadId:z.string().trim().min(1).max(128),minutes,limit,refresh:z.boolean().optional(),
  hspTenant:customer.optional()
},traceWithHandles);
register('soc_hsp_case','HSP only. preview reads live case, tasks and alerts. Read PROMPT_MODE_B.md HSP before writing. Use exact caseNumber, tenantId and internal recordId. fill saves both SOP forms with Medium priority and severity. severity sets Medium only. fill_close additionally saves conclusion, classification and resolves. Writes require explicit user intent. Check verified and completed after every call.',hspActionSchema,runHspAction);
register('soc_hsp_backlog','Rendered HSP Alert Operations by default. Extension API scopes use the last observed backlog or stats request on the matching tab. HSP IDs are local.',{
  customer:customer.optional(),limit,browserSource:batchSchema.browserSource,
  scope:z.enum(['board','alerts_api','cases_api','alert_stats','alert_detail','case_alerts','dashboard']).optional(),
  recordId:z.string().regex(/^[\w-]+$/).optional().describe('HSP alert or case ID already viewed on this tab'),
  tenantId:customer.optional().describe('Match the observed HSP tenant_id'),
  assignedToMe:z.boolean().optional().describe('cases_api only. Require the signed-in HSP Assigned to me filter and Open status.'),
  offset:z.number().int().nonnegative().optional()
},args=>{
  if(args.assignedToMe&&args.scope!=='cases_api')throw Error('HSP_CASES_SCOPE_REQUIRED');
  if(!args.scope||args.scope==='board'){
    if(args.offset!==undefined||args.recordId||args.tenantId)throw Error('HSP_API_SCOPE_REQUIRED');
    return backlog(args);
  }
  if(args.browserSource!=='edge_extension')throw Error('EDGE_EXTENSION_REQUIRED');
  const detail=['alert_detail','case_alerts'].includes(args.scope);
  if(detail!==Boolean(args.recordId))throw Error('HSP_RECORD_SCOPE_MISMATCH');
  if(args.scope==='dashboard'&&args.tenantId)throw Error('HSP_USE_VIEW_FILTERS');
  if((detail||args.scope==='dashboard')&&args.offset!==undefined)throw Error('HSP_OFFSET_UNSUPPORTED');
  if(args.customer||args.scope==='alert_stats'&&(args.offset!==undefined||args.limit!==undefined))throw Error('HSP_USE_VIEW_FILTERS');
  return extensionCommand({...args,limit:args.limit??20,operation:'hsp_query'}).then(result=>{
    if(args.assignedToMe&&result?.assignedToMe!==true)throw Error('HSP_ASSIGNED_TO_ME_NOT_CONFIRMED');
    return result;
  });
});
register('soc_thehive_inspect','For cases without noibo use thehive_investigate before filling. Read a live TheHive case and tasks by TheHive ID and customer. Use metadataOnly=true to omit large descriptions. Inventory samples alerts and suggests SIEM references. Close preview only checks task readiness.',{
  caseId:z.number().int().positive(),customer,operation:z.enum(['snapshot','inventory','close_preview']),
  sameNameSampleSize:z.number().int().min(1).max(3).optional(),metadataOnly:z.boolean().optional(),browserSource:batchSchema.browserSource
},inspectCase);
import {xql,agentic} from './ocb.mjs';
import {issues} from './web.mjs';
register('siem_mode_a','Elastic inherits Security Alerts time and filters when omitted. alertsTab zero-based. scopeMode=index for raw documents. QRadar Open start_time uses Web on REST 403. Begin with platform and Elastic spaceUrl. autoTrace=false for inventory only. traceMode=cluster batches originals and shares context by behavior. Prefer compact=true for status polling, clusters, paged evidence by verified chainId or ids, and report. Inspect full evidence for exceptions. traceMode=individual for deep trace. Wait for verification. TP/FP need evidenceRef from verification.ref and observed from the ID-specific record. See guide for partial and dangerous findings. Record per id and finalize. list/resume after interruption.',batchSchema,siemModeA);
register('xsiam_mode_a','OCB read-only Mode A. Guide then begin. Use fullView=true for the entire current view without reload, otherwise windowMinutes defaults to 60. Prefer compact=true for polling and paged reports. Share XQL by issueIds. Return behavior fields with issue_id, alert_id or unique causality. Poll auto deep jobs. Review chains by chainId in evidence. Record per ID with verification.ref as evidenceRef and observed from the matching row. splitOnTruncate is opt-in for time-splittable event queries. Use workloadId across submit, poll, evidence, record, finalize, report and resume. One Agentic per workload. Default concurrency 3.',modeSchema,modeA);
register('soc_history','Read local investigation history or record a final SOC report. Copy evidenceVersion from the corresponding trace for reuse. Historical reports alone do not verify current evidence. OCB=ocb, AEON=aeon, Elastic=full spaceUrl, TheHive=customer. Never treat an old result as current without a version check.',{
 operation:z.enum(['read','record']).optional(),
 evidenceVersion:z.string().optional(),
 report:z.object({
   verdict:z.enum(['TP','FP','Indeterminate']),evidence:z.string().trim().min(1),
   behavior:z.string().optional(),outcome:z.string().optional(),impact:z.string().optional(),
   priority:z.string().optional(),gap:z.string().optional(),warnings:z.array(z.string()).optional()
 }).optional(),
 platform:z.enum(['xsiam','qradar','elastic','thehive','crowdstrike']),tenant:z.string().trim().min(1).max(512),id:z.string().trim().min(1)
},history);
register('xsiam_issues','OCB Issues current filter. windowMinutes ends at inventory time. CDP refresh reloads the tab.',{limit,offset:z.number().int().nonnegative().optional(),fullScan:z.boolean().optional(),windowMinutes:minutes,refresh:z.boolean().optional(),browserSource:batchSchema.browserSource},issues);
register('xsiam_xql','Run XQL through OCB internal web endpoints only. Use dataset pipeline and UTC ISO endpoints separated by to.',{query:z.string().min(1),timeRange:z.string().min(1),limit,browserSource:batchSchema.browserSource},xql);
register('xsiam_agentic','Submit or read Endpoint Investigation via OCB web endpoints using last selected model. Poll with same prompt and threadId.',{prompt:z.string().min(1),readExisting:z.boolean().optional(),threadId:z.string().uuid().optional(),browserSource:batchSchema.browserSource},agentic);

import {ariel,qrWeb} from './ariel.mjs';
import {closeOffenses} from './qr-close.mjs';
const stamp=z.string().regex(/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/);
register('qradar_aql','Use query with SELECT and its own times or id,start,stop (console local YYYY-MM-DD HH:mm:ss). Page is one-based, 100 records per server page. Limit caps rows returned per page.',{query:z.string().trim().min(1).optional(),id:z.number().int().positive().optional(),start:stamp.optional(),stop:stamp.optional(),page:z.number().int().positive().optional(),limit,browserSource:batchSchema.browserSource,qradarOrigin:batchSchema.qradarOrigin},ariel);
register('qradar_close_offense','Silent background QRadar offense close/note via logged-in Edge extension (no QRADAR_SEC, no tab hijack, no popup). mode=reasons lists OffenseCloseReason IDs/labels. mode=preview (default) verifies target IDs or ISO [from,to) open window before closing. mode=close requires confirm=true and closeReasonId, posts to /console/do/sem/properties with QRadarCSRF cookie, and reads back summary HTML to verify Closed state. mode=add_note appends a note via saveNotes.',{
  browserSource:batchSchema.browserSource,
  qradarOrigin:batchSchema.qradarOrigin,
  mode:z.enum(['reasons','preview','close','add_note']).optional(),
  ids:z.array(z.number().int().positive()).min(1).max(50).optional(),
  from:z.string().datetime({offset:true}).optional(),
  to:z.string().datetime({offset:true}).optional(),
  timeField:z.enum(['start_time','last_updated_time']).optional(),
  closeReasonId:z.number().int().positive().optional(),
  closeNote:z.string().max(2000).optional(),
  confirm:z.boolean().optional(),
  maxOffenses:z.number().int().min(1).max(50).optional()
},closeOffenses);
import {noibo,resolveCase,mergeAlertsToCase} from './cases.mjs';
register('thehive_noibo','List open noibo cases by assignee display name.',{assignee:customer,limit,browserSource:batchSchema.browserSource},noibo);
register('thehive_merge_alerts','Bulk-merge verified New/Updated TheHive alerts (matching customer kH=, no noibo tag) into existing case(s) assigned to YOUR_THEHIVE_NAME. Supply caseId+alertIds or routes=[{caseId,alertIds}]. Defaults to mode=preview. mode=merge requires confirm=true, runs bounded parallel waves with final readback sweep for uncertain commits. Optional clearDescription=true clears Open case description after each wave.',{
  browserSource:batchSchema.browserSource,
  caseId:z.number().int().positive().optional(),
  customer,
  alertIds:z.array(z.string().regex(/^[\w-]+$/)).min(1).max(300).optional(),
  routes:z.array(z.object({
    caseId:z.number().int().positive(),
    customer:customer.optional(),
    alertIds:z.array(z.string().regex(/^[\w-]+$/)).min(1).max(300)
  })).min(1).max(20).optional(),
  mode:z.enum(['preview','merge']).optional(),
  confirm:z.boolean().optional(),
  allowClosed:z.boolean().optional(),
  concurrency:z.number().int().min(1).max(8).optional(),
  clearDescription:z.boolean().optional(),
  forceClearDescription:z.boolean().optional()
},mergeAlertsToCase);
const target={browserSource:batchSchema.browserSource,caseId:z.number().int().positive(),customer,owner:customer};
register('thehive_close_only','WRITE. Close exactly one open noibo case using legacy tasks, Medium ceiling, Indeterminate and unchanged description.',target,resolveCase);
register('thehive_fill_close','WRITE. Apply supplied description, complete tasks and close one noibo case.',{...target,descriptionDraft:z.string().trim().min(1).max(200000),classification:z.enum(['Indeterminate','False Positive']),closeSummary:z.string().trim().min(1)},resolveCase);
register('elastic_discover','Search an active Kibana data view by ID using exact term/terms filters. from/to optional when view has no time field.',{
 spaceUrl,viewId:customer,from:z.string().datetime().optional(),to:z.string().datetime().optional(),limit,
 fields:z.array(z.string().min(1)).max(100).optional(),
 rawSource:z.boolean().optional(),
 withMeta:z.boolean().optional(),
 terms:z.array(z.object({
   field:z.string().regex(/^[a-zA-Z0-9_.]+$/),
   value:z.union([z.string(),z.number()]).optional(),
   values:z.array(z.union([z.string(),z.number()])).min(1).max(100).optional()
 }).refine(t=>t.value!==undefined||Boolean(t.values?.length),{message:'value or values required'})).min(1).max(12)
},args=>using('elk',discover,args));
register('elastic_search_dsl','Read-only POST /internal/search/es on any index pattern (e.g. *hsc*, enrich-hostname) without requiring a Data View or @timestamp. Returns total, shards, warnings (even on shard failure) and consoleQuery. Prefer limit=0 with aggs first.',{
 spaceUrl,
 index:z.string().trim().min(1).max(512),
 from:z.string().datetime({offset:true}).optional(),
 to:z.string().datetime({offset:true}).optional(),
 timeField:z.string().trim().min(1).max(128).optional(),
 query:z.record(z.string(),z.unknown()).optional(),
 aggs:z.record(z.string(),z.unknown()).optional(),
 sort:z.array(z.unknown()).max(10).optional(),
 sourceFields:z.array(z.string().min(1)).max(100).optional(),
 rawSource:z.boolean().optional(),
 limit:z.number().int().min(0).max(100).optional(),
 trackTotalHits:z.boolean().optional(),
 excludeNulls:z.boolean().optional(),
 maxCellChars:z.number().int().min(0).max(50000).optional(),
 raw:z.boolean().optional()
},args=>using('elk',searchDsl,args));
register('elastic_indices','Discover real Elasticsearch indices, data streams or sampled field names/types (and @timestamp presence) matching pattern. Falls back to /internal/search/es if Kibana Index Management API is blocked.',{
 spaceUrl,
 mode:z.enum(['indices','data_streams','fields']).optional(),
 pattern:z.string().trim().min(1).max(256).optional(),
 limit:z.number().int().min(1).max(200).optional()
},args=>using('elk',listIndices,args));
for(const lang of ['kql','esql'])register('elastic_'+lang,'Kibana '+lang+' with optional UTC [from,to) and Data View ID. ES|QL auto-selects exact view by FROM title, drops all-null columns and truncates cells >1200 chars unless raw=true. Always use KEEP/STATS in ES|QL.',{
 spaceUrl,viewId:customer.optional(),from:z.string().datetime().optional(),to:z.string().datetime().optional(),query:z.string().trim().min(1),limit,
 ...(lang==='esql'?{excludeNullColumns:z.boolean().optional(),maxCellChars:z.number().int().min(0).max(50000).optional(),raw:z.boolean().optional()}:{})
},args=>using('elk',languageSearch,{...args,lang}));
import {windows,watchLogins,stopWatching} from './windows.mjs';
for(const [name,mode] of Object.entries({session_status:'status',browser_show:'show',browser_hide:'hide'}))
 register(name,mode==='status'?'Check browser session status. Prioritizes paired Edge extension and falls back to dedicated CDP profile 43139 only when the extension is unusable. Tab presence does not prove authentication.':'Dedicated SIEM Edge profile 43139. '+mode+' windows. Tab presence does not prove authentication.',mode==='status'?{browserSource:batchSchema.browserSource}:{},async input=>mode==='status'?(input.browserSource==='edge_extension'?{browserSource:'edge_extension',...(await extensionCommand({operation:'session_status'}))}:{browserSource:'cdp',...(await windows(mode))}):windows(mode));
import {workflow} from './workflow.mjs';
import {csStatus,crowdstrike} from './crowdstrike.mjs';
register('siem_cs','Falcon via CS_MCP. login opens Chrome if needed; check soc_cs_status. cids lists customers. switch sets customer alias or CID. detections uses FQL, details uses composite ids, events uses LogScale query with from/to ISO or relative time. Supply customer for data calls.',{
  operation:z.enum(['login','cids','switch','detections','details','events']),
  customer:customer.optional(),timeoutSeconds:z.number().int().min(1).max(1800).optional(),
  ids:z.array(z.string().trim().min(1)).min(1).optional(),filter:z.string().optional(),
  sort:z.string().optional(),offset:z.number().int().nonnegative().optional(),
  limit:z.number().int().positive().optional(),query:z.string().trim().min(1).optional(),
  from:z.string().optional(),to:z.string().optional(),repo:z.string().optional(),
  maxPolls:z.number().int().positive().optional()
},crowdstrike);
register('soc_cs_status','Check the dedicated CS_MCP read tools and login state. No CID changes.',{},csStatus);
const value=z.string().trim().min(1).max(1200);
register('thehive_investigate','Ordinary case without noibo. Use begin, trace each reference by default, then fill with analysis. Preview optional. Only set skipTrace=true on explicit request to skip SIEM. Use the same MCP session. Fill writes Description only. For requested regular closure use fill_close after trace with analysis, classification and closeSummary. Set references at begin for explicit scope. Assignment is manual.',{
 step:z.enum(['guide','begin','resume','trace','preview','fill','fill_close']),
 browserSource:batchSchema.browserSource,
 references:z.array(value).min(1).optional(),
 classification:z.enum(['True Positive','False Positive','Indeterminate']).optional(),
 closeSummary:value.optional(),skipTrace:z.boolean().optional(),refresh:z.boolean().optional(),caseId:z.number().int().positive().optional(),customer:customer.optional(),
 investigationId:z.string().uuid().optional(),reference:value.optional(),query:z.string().optional(),viewId:customer.optional(),ancestorId:value.optional(),minutes,
 analysis:z.object({priority:value.optional(),verdict:value,attack:value,outcome:value,impact:value,risk:value,next:value,recommendation:value,when:value,what:value,protection:value,where:value,who:value}).optional(),
 findings:z.array(z.object({reference:value,eventIndex:z.number().int().nonnegative().optional(),explanation:value.optional()})).optional(),previewId:z.string().uuid().optional()
},workflow);
import {checkCidr, checkIndicators, checkIps, clearTiCooldown, getTiStatus, syncTiFeeds, ALL_PROVIDER_IDS, INDICATOR_PROVIDER_IDS, INDICATOR_TYPES, STATIC_FEED_IDS} from './threat-intel.mjs';
register('ti_status','Check Threat Intelligence provider configuration, masked key status, SQLite cache stats, persistent rate-limit/quota usage, active cooldowns, and synced local threat feeds. Keys are never returned in full.',{},()=>getTiStatus());
register('ti_check_ip','Check one or more IPs across TI providers (default moderate set: AbuseIPDB if configured, Shodan InternetDB, AlienVault OTX, IPInfo/Lite; local Feodo Tracker feed if synced). Tight-quota providers (VirusTotal 4/min & 450/day, GreyNoise 45/wk) are on-demand only to avoid hitting limits. Persists quota & cooldowns in SQLite.',{
  ip:z.string().trim().min(1).max(64).optional(),
  ips:z.array(z.string().trim().min(1).max(64)).min(1).max(500).optional(),
  text:z.string().min(1).max(200000).optional().describe('Raw text/logs containing IP addresses to extract and check'),
  excludeIps:z.array(z.string().trim().min(1).max(64)).max(100).optional().describe('IPs to exclude from checking (e.g. report exclusions)'),
  providers:z.array(z.enum(ALL_PROVIDER_IDS)).min(1).optional().describe('Explicit providers to query (e.g. ["virustotal"] for on-demand deep check)'),
  includeTightProviders:z.boolean().optional().describe('Opt-in to include VirusTotal/GreyNoise in default set (use sparingly)'),
  includeLocalFeeds:z.boolean().optional().describe('Check synced local Feodo Tracker feed (default true)'),
  allowFallback:z.boolean().optional().describe('Automatically switch to healthy backup providers on rate-limit/cooldown/error (default true)'),
  allowStaleFallback:z.boolean().optional().describe('Use expired SQLite cache entry transparently if live API is rate-limited/cooling (default true)'),
  urgent:z.boolean().optional().describe('Urgent incident mode: enables emergency VirusTotal backup if primary reputation fails & allows short polite rate-limit waits'),
  maxAgeInDays:z.number().int().min(1).max(365).optional().describe('AbuseIPDB lookback window in days (default 90)'),
  verbose:z.boolean().optional().describe('Include AbuseIPDB recent report categories and comments'),
  refresh:z.boolean().optional().describe('Bypass local SQLite cache and query live APIs'),
  concurrency:z.number().int().min(1).max(10).optional(),
  maxIps:z.number().int().min(1).max(500).optional(),
  includeReportSummary:z.boolean().optional(),
  includeLinks:z.boolean().optional()
},checkIps);
register('ti_check_cidr','Check a CIDR network block (e.g. 115.76.50.0/24 or 21.0.0.0/8) via local special-range classification and AbuseIPDB check-block endpoint (cached 12h, 90/day safe quota guard).',{
  cidr:z.string().trim().min(1).max(64),
  maxAgeInDays:z.number().int().min(1).max(365).optional(),
  refresh:z.boolean().optional(),
  allowStaleFallback:z.boolean().optional()
},checkCidr);
register('ti_check_indicator','Check non-IP indicators (domain, dns, url, hash, cve, email) using free/low-friction sources (Cloudflare/Google DoH, RDAP, crt.sh, CIRCL Hashlookup, OTX, urlscan search, FIRST EPSS, NVD, XposedOrNot, local CISA KEV/OpenPhish feeds, plus abuse.ch when ABUSECH_AUTH_KEY is set). VirusTotal is on-demand (pass providers:["virustotal"] or includeTightProviders:true).',{
  value:z.string().trim().min(1).max(2048).optional(),
  values:z.array(z.string().trim().min(1).max(2048)).min(1).max(50).optional(),
  type:z.enum(INDICATOR_TYPES).optional().describe('Auto-detected if omitted'),
  providers:z.array(z.enum(INDICATOR_PROVIDER_IDS)).min(1).optional(),
  recordTypes:z.array(z.enum(['A','AAAA','MX','NS','TXT','CNAME','PTR'])).optional().describe('DNS record types for DoH lookup'),
  includeSubdomains:z.boolean().optional().describe('Also query crt.sh for domain subdomains (cached 7d)'),
  includeTightProviders:z.boolean().optional().describe('Opt-in to include VirusTotal (4/min & 450/day safe cap)'),
  allowFallback:z.boolean().optional().describe('Automatically switch to healthy backup providers on rate-limit/cooldown/error (default true)'),
  allowStaleFallback:z.boolean().optional().describe('Use expired SQLite cache entry transparently if live API is rate-limited/cooling (default true)'),
  urgent:z.boolean().optional().describe('Urgent mode: enables emergency VirusTotal backup when primary reputation fails & allows short polite waits'),
  refresh:z.boolean().optional()
},checkIndicators);
register('ti_sync_feeds','Sync zero-key local threat feeds (cisa_kev, feodo_tracker, openphish, blocklist_de, tor_exits) into SQLite for instant offline TI matching, or clear a provider cooldown.',{
  feeds:z.array(z.enum(STATIC_FEED_IDS)).min(1).optional(),
  force:z.boolean().optional().describe('Force re-download even if not expired'),
  clearCooldownProvider:z.string().trim().min(1).max(64).optional().describe('Optional provider ID (or "all") to clear cooldown state instead of syncing feeds')
},async args=>{
  if(args.clearCooldownProvider){
    return clearTiCooldown({provider:args.clearCooldownProvider==='all'?null:args.clearCooldownProvider});
  }
  return syncTiFeeds({feeds:args.feeds,force:args.force});
});
import {diagnostic,detachEdge} from './edge.mjs';
process.stdin.once('end',detachEdge);
process.stdin.once('close',detachEdge);
await server.connect(new StdioServerTransport());
watchLogins();
process.stdin.once('end',stopWatching);
process.stdin.once('close',stopWatching);


