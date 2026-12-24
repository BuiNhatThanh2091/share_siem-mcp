import {hspBoard} from '../edge-extension/hspBoard.mjs';
import {extensionCommand} from './extension-bridge.mjs';
import {permitInvestigatedFill} from '../vendor/soc-mcp-lite-next/src/investigation-gate.mjs';
import {caseLinks} from './links.mjs';
import {activeSpace,spaces} from './remote.mjs';
import {worker as newWorker} from './background.mjs';
import {edge} from './edge.mjs';
import { discoverByFiltersApi, batchInspectCases, readCaseAlertInventory } from '../vendor/soc-mcp-lite-next/src/thehive.mjs';
import { buildTaskPlan, buildSeverityPolicy } from '../vendor/soc-mcp-lite-next/src/close-plan.mjs';
import { selectAlertSamples } from '../vendor/soc-mcp-lite-next/src/mode-b.mjs';

const hive = 'https://sirpmain.your-domain.example.com';
const hsp = 'https://hsp.your-domain.example.com/operations/alerts';
function withHive(browserSource,read){
  if(browserSource==='edge_extension')return read({
    url:()=>hive+'/index.html',
    hiveRead:(method,input)=>extensionCommand({operation:'thehive_read',method,input})
  },[]);
  return withPages(async pages=>{
    const tab=await hiveTab(pages);
    if(!tab)throw Error('THEHIVE_TAB_REQUIRED');
    return read(tab,pages);
  });
}

export async function withPages(read) {
  const browser=await edge();
  return read(browser.contexts()[0].pages());
}

async function hiveTab(pages){
 const p=pages.find(p=>p.url().startsWith(hive+'/index.html#!/cases'))||pages.find(p=>p.url().startsWith(hive+'/index.html'));
 if(p){
 const c=await p.context().newCDPSession(p);
 try{await c.send('Page.setWebLifecycleState',{state:'active'})}finally{await c.detach()}
 }
 return p;
}
async function readBoard(pages) {
  const tab = pages.find(p => p.url().split(/[?#]/)[0] === hsp);
  if (!tab) throw Error('HSP_TAB_REQUIRED');
  return tab.evaluate(hspBoard,hsp);
}

export async function backlog({customer,limit=20,browserSource}) {
  const board=await (browserSource==='edge_extension'?extensionCommand({operation:'hsp_board'}):withPages(readBoard));
  return {...board,rows:board.rows.filter(r=>!customer || r.customer===customer.toLowerCase()).slice(0,limit)};
}

export function preview(record,tasks) {
  if (record.status !== 'Open') return {state:'INELIGIBLE',reason:'CASE_NOT_OPEN'};
  const plan = buildTaskPlan(tasks,true);
  return {previewOnly:true, ...plan, severityPolicy:buildSeverityPolicy(true),
    nativeCloseTaskOutcome:'Cancel',nextTool:'soc_lite_prepare_case_workflow'};
}

export function inspectCase({caseId,customer,operation,sameNameSampleSize=1,metadataOnly=false,browserSource}) {
  return withHive(browserSource,async (page,pages)=>{
    const result = await discoverByFiltersApi(page,{origin:hive,caseIds:[String(caseId)]});
    const matches = result.cases.filter(c=>String(c.caseId)===String(caseId));
    if (matches.length!==1) throw Error('CASE_NOT_UNIQUE');
    const [snapshot] = await batchInspectCases(page,matches,hive);
    const record = snapshot?.caseRecord;
    if (snapshot?.error || !record || record.routeId!==matches[0].routeId || String(record.caseId)!==String(caseId)) {
      throw Error('CASE_NOT_VERIFIED');
    }
    if (record.customer!==customer.toLowerCase()) throw Error('CUSTOMER_MISMATCH');
    const safeRecord = metadataOnly
      ? (({description, ...rest}) => ({
          ...rest,
          descriptionLength: typeof description === 'string' ? description.length : 0,
          descriptionPreview: typeof description === 'string' ? description.slice(0, 200) : '',
          descriptionOmitted: true
        }))(record)
      : record;
    const response = {observedAt:new Date().toISOString(),caseRecord:safeRecord,assignee:snapshot.assignee?.name,tasks:snapshot.tasks};
    if (operation==='close_preview') response.closePreview=preview(record,snapshot.tasks);
    if (operation==='inventory') {
      if(browserSource==='edge_extension'){
        const inventory=await extensionCommand({operation:'thehive_inventory',routeId:record.routeId});
        const sampling=inventory.inventoryComplete&&inventory.alerts.length===inventory.totalAlerts
          ? selectAlertSamples(inventory.alerts,{
              inventoryComplete:true,
              liveReadVerified:true,
              sameNameSampleSize
            })
          : null;
        response.inventory={...inventory,sampling};
        response.links=caseLinks({caseId,customer,alerts:response.inventory.alerts,browserSource,spaces:await spaces({browserSource})});
        return response;
      }
      const worker=await newWorker(page);
      try {
        response.inventory=await readCaseAlertInventory(worker,{origin:hive,caseId,routeId:record.routeId,tabKey:'inventory',sameNameSampleSize,allowPartial:true});
        response.links=caseLinks({caseId,customer,alerts:response.inventory.alerts,spaces:[...new Set(pages.map(p=>activeSpace(p.url())).filter(Boolean))]});
      } finally { await worker.close(); }
    }
    return response;
  });
}

import {fillDescription,completeRequiredTasks,closeOnly} from '../vendor/soc-mcp-lite-next/src/thehive.mjs';
export function searchCases({
  assignee, customer, status = 'Open', tag, title, timeField = 'createdAt',
  from, to, offset = 0, limit = 30,browserSource
}) {
  const start = from ? Date.parse(from) : -Infinity;
  const end = to ? Date.parse(to) : Infinity;
  if (start >= end) throw Error('INVALID_TIME_RANGE');
  return withHive(browserSource,async tab => {
    const result = await discoverByFiltersApi(tab, {origin: hive, assignee, customer, status, tag, compact: true});
    const matches = [];
    let missingTime = 0;
    for (const row of result.cases) {
      if (customer && row.customer?.toLowerCase() !== customer.toLowerCase()) continue;
      if (title && !row.title?.toLowerCase().includes(title.toLowerCase())) continue;
      const value = row[timeField];
      const timestamp = value ? new Date(value).getTime() : NaN;
      if ((from || to) && !Number.isFinite(timestamp)) {
        missingTime++;
        continue;
      }
      if (timestamp < start || timestamp >= end) continue;
      const {summary, ...fields} = row;
      matches.push({...fields, sortTime: timestamp || 0});
    }
    matches.sort((a,b) => b.sortTime - a.sortTime || Number(b.caseId) - Number(a.caseId));
    const cases = matches.slice(offset, offset + limit).map(({sortTime, ...row}) => row);
    const next = offset + cases.length;
    return {
      status, timeField, from, to, offset, total: matches.length, cases,
      more: next < matches.length, nextOffset: next < matches.length ? next : null,
      missingTime, discoveryStatus: result.discoveryStatus, excluded: result.excludedByReason
    };
  });
}

export function noibo({assignee,limit=10,browserSource}){
 return withHive(browserSource,async tab=>{
 const {cases}=await discoverByFiltersApi(tab,{origin:hive,assignee,tag:'noibo',status:'Open',excludeAnomaly:true});
 return cases.filter(c=>c.tags.includes('noibo')&&c.assignee===assignee).slice(0,limit)
 .map(({caseId,title,customer,severity,assignee})=>({caseId,title,customer,severity,assignee}));
 });
}
export function casePriority(severity) {
  return Number(severity) === 1 || String(severity).toLowerCase() === 'low' ? 'Low' : 'Medium';
}

const hasInternalTag = c => c.tags.some(t => t.trim().toLowerCase() === 'noibo');
export const assignedToMe = name => name?.trim().toLowerCase() ===
  (process.env.THEHIVE_ASSIGNEE || 'YOUR_THEHIVE_NAME').trim().toLowerCase();

export async function resolveCase({browserSource,caseId,customer,owner,descriptionDraft,classification='Indeterminate',closeSummary='Chưa phát hiện bất thường'}, investigated){
 const {caseRecord:c,tasks,closePreview:preview}=await inspectCase({browserSource,caseId,customer,operation:'close_preview'});
 if(preview.state!=='PREPARED'||c.owner!==owner||hasInternalTag(c)===Boolean(investigated)||c.tags.some(t=>/^anomaly$/i.test(t)))throw Error('CASE_SCOPE_CHANGED');
 if (investigated && (!descriptionDraft || c.routeId!==investigated.routeId || c.description!==investigated.description || c.severity!==investigated.severity))throw Error('CASE_CHANGED');
 if (descriptionDraft && !investigated) {
   const label = '- **Mức độ (Priority):** ';
   const line = label + casePriority(c.severity);
   const priority = /^- \*\*Mức độ \(Priority\):\*\*[^\n]*/m;
   descriptionDraft = priority.test(descriptionDraft) ? descriptionDraft.replace(priority,line) : line+'\n'+descriptionDraft;
 }
 const plan={...preview,previewOnly:false,caseId:String(caseId),customer:c.customer,routeId:c.routeId,title:c.title,
 ownerLogin:owner,revision:1,classification,closeSummary,descriptionBefore:c.description,descriptionDraft,
 mode:investigated?'INVESTIGATED_FILL_CLOSE':'EXPLICIT_OPERATOR_CLOSE_ONLY',action:descriptionDraft?'FILL_CLOSE':'CLOSE_ONLY'};
 return withHive(browserSource,async tab=>{
 if(!tab)throw Error('THEHIVE_TAB_REQUIRED');
 const [live]=await batchInspectCases(tab,[plan],hive);
 const assignee=live.assignee?.name;
 if(!assignedToMe(assignee))throw Error('ASSIGN_TO_ME_REQUIRED');
 if(live.caseRecord?.owner!==owner||hasInternalTag(live.caseRecord)===Boolean(investigated)||live.caseRecord?.description!==c.description||live.caseRecord.severity!==c.severity)throw Error('CASE_CHANGED');
 plan.assignee=assignee;
 if(browserSource==='edge_extension')return writeHivePlan(plan,c);
 const p=await newWorker(tab);
 try{
 if (investigated) {
   const fillPlan={...plan,action:'FILL_ONLY'};
   permitInvestigatedFill(fillPlan);
   await fillDescription(p,fillPlan,hive);
 } else if(descriptionDraft)await fillDescription(p,plan,hive);
 await completeRequiredTasks(p,plan,hive);
 const result=await closeOnly(p,plan,hive);
 return {state:result.state,caseId,verified:result.verified,severity:result.severity,classification,closedTasks:plan.nativeCloseTasks.length};
 }finally{await p.close()}
 });
}




import {save as saveProgress,read as readProgress,atomic} from './journal.mjs';
export async function writeHivePlan(plan,c,send=extensionCommand,inspect=inspectCase){
 const close=plan.action!=='FILL_ONLY';
 const expected={...c};
 const tasks=(plan.taskSnapshot??[]).map(t=>({...t}));
 const read=async resolved=>{
   const live=await inspect({browserSource:'edge_extension',caseId:Number(plan.caseId),customer:c.customer,operation:'snapshot'});
   const row=live.caseRecord;
   if(row.routeId!==c.routeId||row.owner!==c.owner||row.title!==c.title||row.description!==expected.description||
      row.severity!==(resolved?Math.min(2,c.severity):c.severity)||JSON.stringify(row.tags)!==JSON.stringify(c.tags)||
      (resolved?!['Resolved','Closed'].includes(row.status):row.status!=='Open'))throw Error('THEHIVE_VERIFY_CASE_CHANGED');
   if(close){
     if(!assignedToMe(live.assignee))throw Error('ASSIGN_TO_ME_REQUIRED');
     if(tasks.length!==live.tasks.length||tasks.some(t=>!live.tasks.some(r=>r.id===t.id&&r.title===t.title&&r.group===t.group&&r.status===t.status)))throw Error('THEHIVE_VERIFY_TASKS_CHANGED');
   }
   return row;
 };
 const mutate=async(kind,value,task)=>{
   const key=['hive-step',c.customer,c.routeId];
   if(send===extensionCommand)atomic(()=>{
     if(readProgress(key)?.pending)throw Error('THEHIVE_WRITE_UNCERTAIN');
     saveProgress(key,{kind,at:Date.now(),pending:true});
   });
   const result=await send({operation:'thehive_mutation',kind,value,task,expected});
   if(!result?.ok)throw Error('THEHIVE_WRITE_UNCERTAIN');
   if(send===extensionCommand)saveProgress(key,{kind,at:Date.now(),pending:false});
 };
 await read(false);
 if(plan.descriptionDraft&&plan.descriptionDraft!==expected.description){
   await mutate('description',plan.descriptionDraft);
   expected.description=plan.descriptionDraft;
   await read(false);
 }
 if(!close)return {state:'FILLED_VERIFIED',verified:true,caseId:c.caseId};
 for(const required of plan.requiredTasks){
   const task=tasks.find(t=>t.id===required.id);
   if(task.status==='Waiting'){await mutate('task','InProgress',task);task.status='InProgress';}
   if(task.status==='InProgress'){await mutate('task','Completed',task);task.status='Completed';}
   if(task.status!=='Completed')throw Error('MANDATORY_TASK_INCOMPLETE');
 }
 await read(false);
 const resolutionStatus=plan.classification.replaceAll(' ','');
 await mutate('resolve',{resolutionStatus,summary:plan.closeSummary});
 for(const task of tasks)if(plan.nativeCloseTasks.some(t=>t.id===task.id))task.status='Cancel';
 const row=await read(true);
 if(row.resolutionStatus?.replaceAll(' ','')!==resolutionStatus||row.summary!==plan.closeSummary)throw Error('THEHIVE_RESOLUTION_UNVERIFIED');
 return {state:'CLOSED_VERIFIED',verified:true,caseId:c.caseId,severity:row.severity,classification:plan.classification,closedTasks:plan.nativeCloseTasks.length};
}

function normalizeCustomerTag(customerTag) {
  if (!customerTag) return null;
  const raw = String(customerTag).trim();
  if (!raw) return null;
  const value = /^kh=/i.test(raw) ? raw.slice(3).trim() : raw;
  return value ? { queryTag: 'kH=' + value, lowerTag: ('kH=' + value).toLowerCase() } : null;
}

export async function searchAlertsFiltered(args, send = extensionCommand) {
  const {customerTag, statuses, autoPaginate = false, maxPages = 5, limit = 50, offset = 0, ...rest} = args;
  const tagSpec = normalizeCustomerTag(customerTag);
  const statusList = Array.isArray(statuses) && statuses.length
    ? [...new Set(statuses.map(s => String(s).trim()).filter(Boolean))]
    : rest.status ? [rest.status] : [undefined];
  const pageLimit = Math.min(Math.max(1, Number(limit) || 50), 100);
  const seen = new Set();
  const rows = [];
  const statusCounts = {};
  let rawFetched = 0;
  let filteredOut = 0;
  let hasMore = false;
  let nextOffset = null;
  const serverTag = rest.tag ?? tagSpec?.queryTag;

  for (const st of statusList) {
    let curOffset = statusList.length === 1 ? (Number(offset) || 0) : 0;
    const pagesLimit = autoPaginate ? Math.min(Math.max(1, maxPages), 10) : 1;
    let countForStatus = 0;
    for (let page = 0; page < pagesLimit; page++) {
      const payload = {
        ...rest,
        scope: 'alerts_search',
        operation: 'hive_query',
        ...(st ? {status: st} : {}),
        ...(serverTag ? {tag: serverTag} : {}),
        offset: curOffset,
        limit: pageLimit
      };
      const res = await send(payload);
      const batch = Array.isArray(res?.rows) ? res.rows : [];
      rawFetched += batch.length;
      for (const row of batch) {
        const id = row?._id ?? row?.id;
        if (id && seen.has(id)) continue;
        if (tagSpec) {
          const tags = Array.isArray(row?.tags) ? row.tags.map(t => String(t).trim().toLowerCase()) : [];
          if (!tags.includes(tagSpec.lowerTag)) {
            filteredOut++;
            continue;
          }
        }
        if (id) seen.add(id);
        rows.push(row);
        countForStatus++;
      }
      if (res?.nextOffset == null || batch.length === 0) {
        if (statusList.length === 1) nextOffset = null;
        break;
      }
      curOffset = res.nextOffset;
      if (page === pagesLimit - 1) {
        hasMore = true;
        if (statusList.length === 1) nextOffset = curOffset;
      }
    }
    if (st) statusCounts[st] = countForStatus;
  }

  return {
    scope: 'alerts_search',
    ...(tagSpec ? {customerTag: tagSpec.queryTag} : {}),
    ...(statusList.length > 1 || statusList[0] ? {statuses: statusList.filter(Boolean), statusCounts} : {}),
    rawFetched,
    filteredOut,
    totalReturned: rows.length,
    truncated: hasMore,
    nextOffset,
    rows
  };
}

export async function mergeAlertsToCase({caseId,customer,alertIds,routes,mode='preview',confirm=false,allowClosed=false,concurrency,clearDescription=false,forceClearDescription=false,browserSource},
 send=extensionCommand,inspect=inspectCase){
 if(browserSource!=='edge_extension')throw Error('EDGE_EXTENSION_REQUIRED');
 if(!['preview','merge'].includes(mode))throw Error('INVALID_OPERATION');
 if(Array.isArray(routes)&&routes.length){
   const results=[];
   let merged=0,skipped=0,failed=0,remaining=0,requested=0;
   for(const entry of routes){
     const out=await mergeAlertsToCase({
       caseId:entry.caseId,customer:entry.customer??customer,alertIds:entry.alertIds,
       mode,confirm,allowClosed,concurrency,clearDescription,forceClearDescription,browserSource
     },send,inspect);
     results.push(out);
     if(mode==='merge'&&out?.counts){
       requested+=out.counts.requested;merged+=out.counts.merged;skipped+=out.counts.skipped;failed+=out.counts.failed;remaining+=out.counts.remaining;
     }
   }
   return mode==='merge'
     ? {ok:true,mode:'merge',routesCount:routes.length,counts:{requested,merged,skipped,failed,remaining},results}
     : {mode:'preview',routesCount:routes.length,results};
 }
 if(!caseId)throw Error('CASE_ID_REQUIRED');
 const ids=[...new Set((alertIds??[]).map(x=>String(x).trim()).filter(Boolean))];
 if(!ids.length)throw Error('ALERT_IDS_REQUIRED');
 if(mode==='merge'&&confirm!==true)throw Error('MERGE_CONFIRM_REQUIRED');
 const targetCustomer=String(customer??'').trim().toLowerCase();
 const safeConcurrency=Math.max(1,Math.min(8,Number(concurrency)||4));
 const live=await inspect({browserSource:'edge_extension',caseId:Number(caseId),customer:targetCustomer,operation:'snapshot'});
 const c=live?.caseRecord;
 if(!c||String(c.caseId)!==String(caseId)||c.customer!==targetCustomer)throw Error('CASE_NOT_VERIFIED');
 if(!assignedToMe(live.assignee))throw Error('ASSIGN_TO_ME_REQUIRED');
 if((c.tags??[]).some(t=>String(t).trim().toLowerCase()==='noibo'))throw Error('NOIBO_USE_EXISTING_WORKFLOW');
 const allowed=allowClosed?['Open','Resolved']:['Open'];
 if(!allowed.includes(c.status))throw Error('CASE_NOT_READY');
 const expectedFrom=record=>({routeId:record.routeId,caseId:String(record.caseId),customer:targetCustomer,owner:record.owner,title:record.title,description:record.description||'',severity:Number(record.severity),tags:record.tags||[]});
 if(mode==='preview'){
   const res=await send({operation:'thehive_mutation',kind:'preview_alerts',expected:expectedFrom(c),value:{alertIds:ids,allowClosed,readConcurrency:8}});
   return {mode:'preview',case:{caseId:c.caseId,routeId:c.routeId,customer:c.customer,status:c.status,severity:c.severity,assignee:live.assignee,title:c.title},ready:res?.ready??[],skipped:res?.skipped??[]};
 }
 // Process large waves inside the worker with a soft deadline; automatically continue any remaining IDs across waves.
 const merged=[],skipped=[],failed=[];
 const queue=[...ids];
 const batchSize=30;
 let current=c,currentAssignee=live.assignee,wave=0,lastDescriptionCleared,lastDescriptionClearError;
 while(queue.length>0){
   if(wave>0){
     const refreshed=await inspect({browserSource:'edge_extension',caseId:Number(caseId),customer:targetCustomer,operation:'snapshot'});
     const next=refreshed?.caseRecord;
     if(!next||next.routeId!==c.routeId||String(next.caseId)!==String(caseId)||next.customer!==targetCustomer||next.owner!==c.owner||next.title!==c.title||Number(next.severity)!==Number(c.severity))throw Error('CASE_CHANGED');
     if(!assignedToMe(refreshed.assignee))throw Error('ASSIGN_TO_ME_REQUIRED');
     if((next.tags??[]).some(t=>String(t).trim().toLowerCase()==='noibo'))throw Error('NOIBO_USE_EXISTING_WORKFLOW');
     if(!allowed.includes(next.status))throw Error('CASE_NOT_READY');
     current=next;
     currentAssignee=refreshed.assignee;
   }
   const chunk=queue.splice(0,batchSize);
   const res=await send({operation:'thehive_mutation',kind:'merge_alerts',expected:expectedFrom(current),value:{alertIds:chunk,allowClosed,concurrency:safeConcurrency,timeBudgetMs:68000,clearDescription:Boolean(clearDescription||forceClearDescription),forceClearDescription:Boolean(forceClearDescription)}});
   merged.push(...(res?.merged??[]));
   skipped.push(...(res?.skipped??[]));
   failed.push(...(res?.failed??[]));
   if(res?.descriptionCleared!==undefined)lastDescriptionCleared=res.descriptionCleared;
   if(res?.descriptionClearError)lastDescriptionClearError=res.descriptionClearError;
   const deferred=Array.isArray(res?.remaining)?res.remaining.filter(Boolean):[];
   if(deferred.length){
     if(deferred.length>=chunk.length){queue.unshift(...deferred);break;}
     queue.unshift(...deferred);
   }
   wave++;
 }
 const counts={requested:ids.length,merged:merged.length,skipped:skipped.length,failed:failed.length,remaining:queue.length};
 return {ok:true,caseId:String(c.caseId),routeId:c.routeId,severity:Number(c.severity),assignee:currentAssignee,waves:wave,concurrency:safeConcurrency,counts,
   ...(lastDescriptionCleared!==undefined?{descriptionCleared:lastDescriptionCleared}:{}),
   ...(lastDescriptionClearError?{descriptionClearError:lastDescriptionClearError}:{}),
   merged,skipped,failed,remaining:queue};
}
