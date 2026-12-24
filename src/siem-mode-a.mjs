import {setTimeout as sleep} from 'node:timers/promises';
import {delta} from './delta.mjs';
import {qrTenant} from './qr-tenant.mjs';
import {compactCheck,chainGroups} from './behavior-chains.mjs';
import {verifySiem,checkData,linkedRecords} from './verify-siem.mjs';
import {coverage,validateFinding} from './verification.mjs';
import {clusterTrace} from './cluster-trace.mjs';
import {qrClusterTrace} from './qr-cluster.mjs';
import {explainToolError} from './tool-errors.mjs';
import {diagnostic} from './edge.mjs';
import {randomUUID} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {validateBatch} from './findings.mjs';
import {profiles,requirements} from './profiles.mjs';
import {z} from 'zod';
import {read,save,atomic,hash} from './journal.mjs';
import {recordAssessment} from './assessment.mjs';
import {persistentTrace} from './history.mjs';
import {connect,elastic,qradar,discover,linkFields,eventParents} from './adapters.mjs';
import {remote} from './remote.mjs';
import {runAuthenticated} from './login-flow.mjs';

const id = z.string().trim().min(1);
const positive = z.number().int().positive();
const date = z.string().datetime({offset:true});
export const batchSchema = {
  step:z.enum(['guide','begin','list','inventory','clusters','trace','status','resume','evidence','record','report','finalize']),
  afterRevision:z.number().int().nonnegative().optional(),waitMs:z.number().int().min(0).max(10000).optional(),previousWorkloadId:id.optional(),behaviorProfile:z.enum(Object.keys(profiles)).optional(),requiredFields:z.array(id).max(32).optional(),
  state:z.enum(['pending','running','missing','review','recorded','reused']).optional(),
  platform:z.enum(['elastic','qradar']).optional(), spaceUrl:z.string().url().optional(),
  browserSource:z.enum(['cdp','edge_extension']).optional(),
  qradarOrigin:z.string().url().optional(),
  ids:z.array(id).min(1).optional(),workloadId:id.optional(),clusterId:id.optional(),chainId:id.optional(),behaviorId:id.optional(),
  traceMode:z.enum(['cluster','individual']).optional(),scopeMode:z.enum(['alerts','index']).optional(),alertsTab:z.number().int().nonnegative().optional(),from:date.optional(),to:date.optional(),status:id.optional(),
  timeField:z.enum(['start_time','last_updated_time','close_time']).optional(),
  concurrency:positive.optional(),minutes:positive.optional(),eventLimit:positive.optional(),groupMinutes:positive.optional(),batchSize:positive.optional(),
  refresh:z.boolean().optional(),autoTrace:z.boolean().optional(),compact:z.boolean().optional(),
  offset:z.number().int().nonnegative().optional(),limit:positive.optional(),
  findings:z.array(z.object({
    id,deepObserved:id.optional(),observed:id.optional(),evidenceRef:id.optional(),justification:id.optional(),benignEvidence:id.optional(),verdict:z.enum(['TP','FP','Indeterminate']),evidence:id,
    protection:id.optional(),behavior:id.optional(),outcome:id.optional(),impact:id.optional(),
    priority:id.optional(),gap:id.optional(),warnings:z.array(id).optional()
  })).optional()
};

import {acquire,exclusive} from './lock.mjs';
const active = new Map();
const key = wid => ['siem-mode-a',wid];
const registry = ['siem-mode-a-list'];
const evidenceKey = (w,row) => ['siem-evidence',w.id,row.id];
const field = (o,k) => o[k] ?? k.split('.').reduce((a,b)=>a?.[b],o);
const errorCode = e => String(e?.message || 'TRACE_FAILED').split(':')[0].slice(0,100);

function describe(w,src) {
  const s=src._source ?? src;
  const rule=s['kibana.alert.rule.name'] || s.description || s.title;
  const host=field(s,'host.name');
  const user=field(s,'user.name');
  const source=field(s,'source.ip') ?? s.offense_source;
  const destination=field(s,'destination.ip');
  const time=s['@timestamp'] ?? s['kibana.alert.original_time'] ?? s[w.timeField] ?? s.endTime;
  const bucket=Math.floor(new Date(time).getTime()/900000);
  const links={};
  if(w.platform==='elastic'){
    for(const key of linkFields){
      const v=field(s,key);
      if(typeof v==='string'&&v.length)links[key]=v;
    }
    const terms=field(s,'kibana.alert.threshold_result.terms') ?? field(s,'kibana.alert.threshold_result')?.terms;
    if(Array.isArray(terms))for(const term of terms){
      if([...linkFields,'user.target.name','host.name','user.name','source.ip','destination.ip'].includes(term.field)
          && typeof term.value==='string')links[term.field]=term.value;
    }
  }
  const cliIP=field(s,'cliIP'),reqHost=field(s,'reqHost'),eventType=field(s,'sophos_central.event.type');
  const entity=host||user||source||destination||cliIP;
  const group=hash([rule,host,user,source,destination,cliIP,reqHost,eventType,bucket,entity?null:src._id??src.id]);
  const parents=eventParents(field(s,'kibana.alert.ancestors'));
  return {parent:parents.length===1?{index:parents[0].index,id:parents[0].id}:undefined,rule:rule?.slice(0,180),host,user,source,destination,time,originalTime:s['kibana.alert.original_time'],clusterId:group.slice(0,16),
    links:Object.keys(links).length?links:undefined,cliIP,reqHost,eventType,domain:s.domain_id??s.domain,eventCount:s.event_count,
    severity:s['kibana.alert.severity']??s.severity,status:s['kibana.alert.workflow_status']??s.status};
}

function create(a) {
  if(!a.platform)throw Error('PLATFORM_REQUIRED');
  const elk=a.platform==='elastic';
  if(elk&&!a.spaceUrl)throw Error('SPACE_URL_REQUIRED');
  const to=a.to??new Date().toISOString();
  const from=a.from??new Date(Date.parse(to)-3600000).toISOString();
  if(Date.parse(from)>=Date.parse(to))throw Error('INVALID_RANGE');
  const statuses=elk?['all','open','closed','acknowledged']:['all','open','closed','hidden'];
  const explicitEdgeRange = a.browserSource === 'edge_extension' && !!a.from && !!a.to;
  const wantsAlertsView = a.alertsTab != null || a.status?.toLowerCase() === 'view';
  const scopeMode=elk?(a.scopeMode??(explicitEdgeRange && !wantsAlertsView ? 'index' : 'alerts')):'offenses';
  if(scopeMode==='alerts')statuses.push('view');
  const status=a.status?.toLowerCase()??(scopeMode==='alerts'?'view':'all');
  if(!statuses.includes(status))throw Error('INVALID_STATUS');
  const items=[...new Set(a.ids)].map(id=>({id,state:'pending',clusterId:id}));
  if(a.qradarOrigin&&(elk||a.browserSource!=='edge_extension'))throw Error('QRADAR_ORIGIN_REQUIRES_EDGE_EXTENSION');
  const w={id:randomUUID(),platform:a.platform,spaceUrl:a.spaceUrl,tenant:elk?a.spaceUrl:qrTenant(a.qradarOrigin),
    browserSource:a.browserSource??'cdp',qradarOrigin:a.qradarOrigin??(!elk&&a.browserSource==='edge_extension'?'https://qradar-aeon.your-domain.example.com':undefined),
    from,to,status,scopeMode,inheritTime:scopeMode==='alerts'&&!a.ids&&!a.from&&!a.to,traceMode:a.traceMode??(!a.ids?'cluster':'individual'),alertsTab:a.alertsTab,autoTrace:a.autoTrace??true,timeField:a.timeField??'start_time',items,byId:!!a.ids,
    complete:!!a.ids,total:a.ids?items.length:null,warnings:[],minutes:a.minutes??(elk?15:60),
    eventLimit:a.eventLimit??20,concurrency:a.concurrency??3,refresh:a.refresh??false};
  w.requiredFields=requirements(a);
  if(a.previousWorkloadId){
    const prior=read(key(a.previousWorkloadId));
    if(!prior||prior.platform!==w.platform||prior.tenant!==w.tenant||prior.browserSource!==w.browserSource)throw Error('DELTA_SCOPE_MISMATCH');
    w.previousWorkloadId=prior.id;
  }
  atomic(()=>{
    save(key(w.id),w);
    save(registry,[{workloadId:w.id,platform:w.platform,tenant:w.tenant,from,to},...(read(registry)??[])]);
  });
  return w;
}

async function withSource(w,fn) {
  const elk=w.platform==='elastic';
  return runAuthenticated(elk?'siem_elastic':'siem_qradar',w,async()=>{
    const client=await connect(elk?'elk':'qr',w.spaceUrl,w.browserSource,w.qradarOrigin??'https://qradar-aeon.your-domain.example.com');
    try {return await fn(client.call)} finally {await client.close()}
  });
}

async function inventory(w) {
  const seen=new Set(w.items.map(r=>r.id));
  await withSource(w,async call=>{
    const fetchPage=w.platform==='elastic'?elastic:qradar;
    if(w.scopeMode==='alerts'&&!w.view){
      w.view=await call.alertsView(w);
      if(w.inheritTime){
        w.from=w.view.from;w.to=w.view.to;
        atomic(()=>save(registry,(read(registry)??[]).map(r=>r.workloadId===w.id?{...r,from:w.from,to:w.to}:r)));
      }
      if(w.view.uiTotal==null)w.warnings.push('UI_TOTAL_UNAVAILABLE');
      if(w.view.ambiguous)w.warnings.push('MULTIPLE_ALERTS_TABS_USED_FIRST');
    }
    while(!w.complete) {
      const page=await fetchPage(call,{operation:'inventory',spaceUrl:w.spaceUrl,from:w.from,to:w.to,
        view:w.view,timeField:w.timeField,status:w.status,cursor:w.cursor,limit:100});
      if(w.total!=null && page.total!==w.total)w.warnings.push('TOTAL_CHANGED');
      w.total=page.total;
      if(w.platform==='qradar')w.inventorySource={endpoint:page.source,fallback:page.fallback,pagesRead:page.pagesRead};
      if(w.view?.uiTotal!=null&&page.total!==w.view.uiTotal)w.warnings.push('ALERTS_UI_TOTAL_MISMATCH');
      if(page.rangeVerified===false||page.excluded)w.warnings.push('CHECK_RANGE');
      const before=seen.size;
      for(const src of page.alerts??page.offenses) {
        if((src._id??src.id)==null||String(src._id??src.id).trim()==='')throw Error('INVENTORY_ID_MISSING');
        const id=String(src._id??src.id);
        if(seen.has(id)){w.warnings.push('DUPLICATE_OR_MOVED_ID');continue;}
        seen.add(id);
        w.items.push({id,...describe(w,src),state:'pending'});
      }
      if (page.more && (page.nextCursor==null || JSON.stringify(page.nextCursor)===JSON.stringify(w.cursor) || before===seen.size)) throw Error('INVENTORY_STALLED');
      w.cursor=page.nextCursor;
      w.complete=!page.more;
      w.warnings=[...new Set(w.warnings)];
      save(key(w.id),w);
    }
  });
}

async function extraElastic(w,row,result) {
  return withSource(w,async call=>{
    if(result?.parents?.length) {
      for(const parent of result.parents) {
        try {
          const hit=await elastic(call,{operation:'trace',spaceUrl:w.spaceUrl,id:row.id,
            ancestorId:parent.id,minutes:w.minutes,limit:w.eventLimit});
          if(hit.original||hit.events.length)return {...hit,selectedAncestor:parent.id,
            remainingParents:result.parents.filter(p=>p.id!==parent.id)};
        } catch(e) {row.warning=errorCode(e);row.diagnostic=explainToolError(row.warning,e?.details);}
      }
    }
    const terms=[['host.name',row.host],['source.ip',row.source],['destination.ip',row.destination],
      ['user.name',row.user],['cliIP',row.cliIP],['reqHost',row.reqHost]].filter(([,v])=>typeof v==='string'&&v.trim()).map(([field,value])=>({field,value}));
    const t=Date.parse(row.originalTime??row.time);
    if(!terms.length||!Number.isFinite(t))throw Error('NEED_SOURCE_FIELDS');
    const views=(await elastic(call,{operation:'views',spaceUrl:w.spaceUrl})).data_view;
    const hint=/iis/i.test(row.rule)?'iis.access':/akamai|akm/i.test(row.rule)?'akamai':/sophos/i.test(row.rule)?'sophos':/process|spawn/i.test(row.rule)?'endpoint.events.process':null;
    const view=views.filter(v=>!v.title.includes(',')&&v.title.startsWith('logs-')&&hint&&v.title.includes(hint)).sort((a,b)=>a.title.length-b.title.length)[0]??views.find(v=>v.title==='logs-*')??views.find(v=>v.title==='logs*');
    if(!view)throw Error('NEED_MATCHING_VIEW');
    const hit=await discover(call,{spaceUrl:w.spaceUrl,viewId:view.id,knownViews:{data_view:views},terms,
      from:new Date(t-w.minutes*60000).toISOString(),to:new Date(t+w.minutes*60000).toISOString(),
      limit:w.eventLimit});
    return {...hit,source:'Discover'};
  });
}

async function traceOne(w,row,refresh) {
  let trace, traceErrorDetails;
  try {
    trace=await runAuthenticated('siem_trace',w,()=>persistentTrace({
      platform:w.platform,id:row.id,spaceUrl:w.spaceUrl,minutes:w.minutes,browserSource:w.browserSource,qradarOrigin:w.qradarOrigin??(w.platform==='qradar'&&w.browserSource==='edge_extension'?'https://qradar-aeon.your-domain.example.com':undefined),
      limit:w.eventLimit,refresh,workloadId:w.id
    }));
  } catch(e) {row.warning=errorCode(e);traceErrorDetails=e?.details;row.diagnostic=explainToolError(row.warning,traceErrorDetails);}
  let result=trace?.result;
  const src=result?.alert??result?.offense;
  if (src) {
    const metadata=describe(w,src);
    for (const [name,value] of Object.entries(metadata)) {
      if (value!=null && (row[name]==null || (name==='clusterId' && row.clusterId===row.id))) row[name]=value;
    }
  }
  if (!result?.original && !result?.events?.length && !result?.linkType) {
    if (w.platform==='elastic' && !result && row.warning) throw Object.assign(Error(row.warning),{details:traceErrorDetails});
    row.warning??=result?.state??'NO_EVENTS';
    if(w.platform==='elastic') {
      if(!src&&!row.time) {
        const [alert]=await withSource(w,call=>elastic(call,{operation:'alerts',spaceUrl:w.spaceUrl,id:row.id}));
        if(alert)Object.assign(row,describe(w,alert));
      }
      result=await extraElastic(w,row,result);
    } else if(w.browserSource==='edge_extension') {
      throw Error(row.warning);
    } else {
      const client=await remote('qr');
      try {result=await client.recentEvents(Number(row.id))} finally {await client.close()}
      row.warning='RECENT_EVENTS_ONLY';
    }
  }
  const events=result.events??[];
  if(result.warning||result.state==='RECENT_EVENTS_ONLY')row.warning=result.warning??result.state;
  if(result.linkType==='THRESHOLD_CANDIDATES') {
    row.linkType=result.linkType;
    row.contextTotal=result.contextTotal;
    row.expectedCount=result.expectedCount;
  }
  row.count=events.length;
  row.original=!!result.original;
  if(w.platform==='elastic'&&!row.original)row.warning??='CONTEXT_ONLY';
  if(w.platform==='qradar' && Number.isFinite(row.eventCount)){
    row.contextTotal=row.eventCount;
    row.contextSampled=row.eventCount>events.length;
  }
  row.sourceIndex=result.index??result.view??result.source;
  row.truncated=!!result.remainingParents?.length || (result.truncated ?? events.length>=w.eventLimit);
  row.version=trace?.result===result?trace.assessment?.evidenceVersion:null;
  row.state=row.original||events.length?'review':'missing';
  if(row.version && trace.assessment.reusable && !row.truncated && !row.contextSampled && !row.warning) {
    row.report=trace.assessment.previous.report;
    row.state='reused';
  }
  return result;
}

async function boundedTrace(w,row,refresh) {
  // Late results must not overwrite a later retry or a recorded assessment.
  const draft={...row};
  let timer;
  try {
    const timeout=new Promise((_,reject)=>{
      timer=setTimeout(()=>reject(Error('TRACE_TIMEOUT')),120000);
    });
    const result=await Promise.race([traceOne(w,draft,refresh),timeout]);
    save(evidenceKey(w,row),result);
    Object.assign(row,draft);
  } finally {clearTimeout(timer)}
}

function recoverInterrupted(w) {
  for(const row of w.items) {
    if(row.state!=='running')continue;
    row.state='pending';
    row.warning='TRACE_INTERRUPTED';
  }
}

function select(w,a) {
  const ids=a.ids && new Set(a.ids);
  return w.items.filter(row=>(!a.chainId||a.chainId===row.verification?.chainId)&&(!ids||ids.has(row.id))&&(!a.clusterId||a.clusterId===row.clusterId)&&(!a.behaviorId||a.behaviorId===row.behaviorId));
}

async function run(w,a) {
  delete w.error;
  delete w.diagnostic;
  if(!w.complete && !a.chainId && !a.clusterId && !a.ids && !a.behaviorId) {
    try {await inventory(w)} catch(e) {w.error=errorCode(e);w.diagnostic=explainToolError(w.error,e?.details)}
  }
  if(!w.autoTrace)return;
  delete w.clusterFallback;
  delete w.clusterDiagnostic;
  let queue=select(w,a).filter(row=>a.refresh||['pending','missing','running'].includes(row.state)||(!row.verification&&['review','reused'].includes(row.state)));
  const verifyRows=[...queue];
  for(const row of verifyRows){
    delete row.verification;
    delete row.report;
  }
  const forceRefresh=w.refresh||a.step!=='begin'||!!w.requiredFields?.length;
  delete w.clusterStats;
  w.refresh=false;
  if(w.traceMode==='cluster'&&(w.platform==='qradar'||queue.some(r=>r.parent))){
    for(const row of queue) {
      row.state='pending';
      delete row.warning;
      delete row.contextTotal;
      delete row.contextSampled;
      delete row.linkType;
      delete row.report;
    }
    let lastSave=Date.now();
    const checkpoint=()=>{
      if(Date.now()-lastSave<2000)return;
      save(key(w.id),w);
      lastSave=Date.now();
    };
    try{
      if(w.platform==='qradar')await qrClusterTrace(w,queue,forceRefresh,checkpoint);
      else await withSource(w,call=>clusterTrace(call,w,queue,forceRefresh,undefined,checkpoint));
    }
    catch(e){w.clusterFallback=errorCode(e);w.clusterDiagnostic=explainToolError(w.clusterFallback,e?.details);}
    queue=queue.filter(r=>r.state==='pending');
    if(w.clusterStats)w.clusterStats.individualFallbacks=queue.length;
    save(key(w.id),w);
  }
  let next=0;
  async function worker() {
    while(next<queue.length) {
      const row=queue[next++];
      save(evidenceKey(w,row),null);
      delete row.behaviorId;
      delete row.contextReused;
      delete row.sharedContext;
      delete row.contextSampled;
      delete row.linkType;
      delete row.contextTotal;
      row.original=false;
      row.count=0;
      row.truncated=false;
      row.state='running';
      delete row.report;
      delete row.warning;
      delete row.diagnostic;
      delete row.version;
      try {await boundedTrace(w,row,forceRefresh)}
      catch(e) {row.state='missing';row.warning=errorCode(e);row.diagnostic=explainToolError(row.warning,e?.details);}
      save(key(w.id),w);
    }
  }
  const workers=await Promise.allSettled(Array.from({length:Math.min(w.concurrency,queue.length)},worker));
  const failed=workers.find(result=>result.status==='rejected');
  if(failed)throw failed.reason;
  if(verifyRows.length)await verifySiem(w,verifyRows,fn=>withSource(w,fn));
  if(w.previousWorkloadId&&w.complete&&w.items.length===w.total&&!w.warnings.length){
    w.delta=delta(read(key(w.previousWorkloadId)).items,w.items);
    const invalid=new Set([...w.delta.affected,...w.delta.unknown,...w.delta.changed,...w.delta.added]);
    for(const row of w.items)if(invalid.has(row.id)&&row.state==='reused'){row.state='review';delete row.report}
  }
}

function page(rows,{offset=0,limit=10}) {
  const values=rows.slice(offset,offset+limit);
  const end=offset+values.length;
  return {count:rows.length,offset,rows:values,more:end<rows.length,nextOffset:end<rows.length?end:null};
}

function summary(w) {
  const states={};
  for(const row of w.items) states[row.state]=(states[row.state]??0)+1;
  const inventoryMatched=w.complete && w.total!=null && w.items.length===w.total &&
    (w.view?.uiTotal==null || w.view.uiTotal===w.total);
  const coverageVerified=inventoryMatched && !w.warnings.length && !w.error;
  const running=active.has(w.id);
  const outstanding=w.items.length-(states.recorded??0)-(states.reused??0);
  let next='finalize';
  if(!w.complete||states.pending||states.running)next='resume';
  if(states.missing&&!states.pending&&!states.running)next='evidence';
  if(states.review)next='evidence';
  if(running)next='status';
  if(w.autoTrace===false&&w.complete&&!running)next='finalize';
  const issues=w.items.filter(row=>(w.autoTrace!==false&&['recorded','reused'].includes(row.state)&&!row.verification?.linked)||row.verification?.partial||row.verification?.comparisonGap||row.verification?.childIncomplete||row.verification?.signals?.length&&row.verification.deep!=='complete'||row.warning||row.truncated||row.contextSampled||row.report?.warnings?.length||row.report?.gap);
  const evidenceCoverage={...coverage(w.items),chains:chainGroups(w.items).length,comparisonGaps:w.items.filter(i=>i.verification?.comparisonGap).length,
    sampled:w.items.filter(row=>row.contextSampled).length,
    truncated:w.items.filter(row=>row.truncated).length,
    unlinked:w.items.filter(row=>row.verification?.linked===false||(!row.verification&&w.platform==='elastic'&&row.original===false)).length,
    gaps:w.items.filter(row=>row.report?.gap).length
  };
  const totals=new Map();
  for(const r of w.items)totals.set(r.rule??'unknown',(totals.get(r.rule??'unknown')??0)+1);
  return {delta:w.delta,evidenceCoverage,byRule:Object.fromEntries(totals),traceMode:w.traceMode,clusterFallback:w.clusterFallback,clusterDiagnostic:w.clusterDiagnostic,behaviorCount:new Set(w.items.map(r=>r.behaviorId).filter(Boolean)).size,flagged:issues.length,workloadId:w.id,platform:w.platform,tenant:w.tenant,scope:w.inheritTime&&!w.view?{source:"alerts",time:"view"}:w.byId?'ids':{from:w.from,to:w.to,status:w.status,inventorySource:w.inventorySource,source:w.scopeMode??(w.platform==='elastic'?'index':'offenses'),timeField:w.platform==='elastic'?'@timestamp':w.timeField,uiTotal:w.view?.uiTotal,queryHash:w.view?.fingerprint,excludesBuildingBlocks:w.view?.excludesBuildingBlocks,alertsTab:w.view?.tab},
    running,clusterStats:w.clusterStats,browserSource:w.browserSource??'cdp',autoTrace:w.autoTrace,inventoryComplete:w.complete,inventoryMatched,coverageVerified,revision:w.revision,evidenceComplete:coverageVerified&&!issues.length&&!outstanding&&w.autoTrace!==false&&evidenceCoverage.linked===w.items.length,total:w.total,unique:w.items.length,
    states,outstanding,partial:!coverageVerified||(w.autoTrace!==false&&outstanding>0)||issues.length>0||running,
    error:w.error,diagnostic:w.diagnostic,warnings:w.warnings,next};
}

function clusters(rows) {
  const groups=new Map();
  for(const row of rows) {
    const {clusterId,host,user,source,destination,rule}=row;
    if(!groups.has(clusterId))groups.set(clusterId,{clusterId,rule,host,user,source,destination,
      count:0,states:{},behaviors:{},sampleIds:[]});
    const g=groups.get(clusterId);
    g.count++;
    if(row.behaviorId){
      const b=g.behaviors[row.behaviorId]??={count:0,sampleId:row.id};
      b.count++;
    }
    g.states[row.state]=(g.states[row.state]??0)+1;
    if(g.sampleIds.length<3)g.sampleIds.push(row.id);
  }
  return [...groups.values()];
}

function evidence(w,row,a) {
  if(!row)throw Error('ID_REQUIRED');
  const data=read(evidenceKey(w,row));
  if(!data||['pending','running'].includes(row.state))return {item:row};
  const {events,rows,alert,original,remainingParents,...meta}=data;
  const {offense,source,query,index,view,filter,selectedAncestor,start,end}=meta;
  const checks=row.verification&&(row.verification.deep||row.verification.childCount!=null)?checkData(w,row):null;
  return {item:row,related:checks?.related,deep:checks?.deep,coverage:meta.coverage,original,source,query,index,view,filter,selectedAncestor,
    sharedContext:meta.shared?{...meta.shared,rows:undefined,...page(meta.shared.rows,a)}:undefined,
    summary:offense?.summary??offense?.description,start,end,
    remainingParents:remainingParents?.length,ancestorIds:remainingParents?.slice(0,10).map(p=>p.id),
    ...page(events??rows??[],{...a,limit:a.limit??3})};
}

function record(w,a) {
  if(!a.findings?.length)throw Error('FINDINGS_REQUIRED');
  if(active.has(w.id))throw Error('WAIT_FOR_VERIFICATION');
  const {valid:entries,rejected}=validateBatch(a,'id',({id,...report})=>{
    const row=w.items.find(r=>r.id===id);
    if(!row)throw Error('UNKNOWN_ID');
    if(row.state==='running'||row.state==='pending')throw Error('TRACE_PENDING');
    if(['recorded','reused'].includes(row.state)&&!row.report?.gap&&!row.report?.warnings?.length)throw Error('ALREADY_RECORDED');
    const records=report.verdict==='Indeterminate'?[]:linkedRecords(w.platform,row,read(evidenceKey(w,row)));
    const deep=row.verification?.deep==='complete'?checkData(w,row)?.deep?.events:undefined;
    validateFinding(report,row.verification,id,records,deep);
    const warnings=new Set(report.warnings);
    if(row.verification?.comparisonGap)warnings.add('CHAIN_COMPARISON_GAP');
    if(row.verification?.childIncomplete)warnings.add('CHILD_LOOKUP_INCOMPLETE');
    if(row.verification?.signals?.length&&row.verification.deep!=='complete')warnings.add('DANGER_TRACE_INCOMPLETE');
    if(row.warning)warnings.add(row.warning);
    if(row.truncated)warnings.add('CHECK_COVERAGE');
    if(row.contextSampled)warnings.add('CONTEXT_SAMPLED');
    if(!row.count&&!row.original)warnings.add('EXTERNAL_EVIDENCE');
    return {row,report:{...report,warnings:[...warnings]}};
  });
  if(entries.length)atomic(()=>{
    for(const {row,report} of entries) {
      recordAssessment({platform:w.platform,tenant:w.tenant,id:row.id,report,evidenceVersion:row.version});
      row.report=report;
      row.state='recorded';
    }
    save(key(w.id),w);
  });
  return rejected;
}

export function siemWorkloadSource(a){
  if(['begin','guide','list'].includes(a.step)||!a.workloadId)return;
  const w=active.get(a.workloadId)??read(key(a.workloadId));
  return w?.browserSource??'cdp';
}
export async function siemModeA(a){
 if(a.step==='record')return exclusive(['siem',a.workloadId],()=>dispatch(a));
 return dispatch(a);
}
async function dispatch(a) {
  if(a.step==='guide')return {prompt:readFileSync(new URL('../PROMPT_MODE_A_SOC.md',import.meta.url),'utf8')};
  if(a.step==='list')return page(read(registry)??[],a);
  if(a.step==='status'&&a.waitMs&&a.afterRevision!=null){
    const until=Date.now()+a.waitMs;
    while(active.get(a.workloadId)?.revision===a.afterRevision&&Date.now()<until)await sleep(100);
  }
  const w=a.step==='begin'?create(a):active.get(a.workloadId)??read(key(a.workloadId));
  if(!w)throw Error('WORKLOAD_NOT_FOUND');
  if(a.browserSource&&a.browserSource!==(w.browserSource??'cdp'))throw Error('WORKLOAD_SOURCE_CHANGED');
  if(w.platform==='qradar'&&w.browserSource==='edge_extension')w.qradarOrigin??='https://qradar-aeon.your-domain.example.com';
  if(!active.has(w.id))recoverInterrupted(w);
  if(['begin','resume','inventory','trace'].includes(a.step)&&!active.has(w.id)) {
    const release=await acquire(['siem',w.id]);
    try{if(read(key(w.id))?.revision!==w.revision)throw Error('STALE_REVISION_RELOAD')}catch(e){release();throw e}
    w.traceMode=a.traceMode??w.traceMode??(w.platform==='elastic'&&!w.byId?'cluster':'individual');
    w.autoTrace=a.step==='inventory'?false:a.autoTrace??(a.step==='trace'?true:w.autoTrace??true);
    w.refresh=a.refresh??w.refresh;
    w.concurrency=a.concurrency??w.concurrency;
    w.minutes=a.minutes??w.minutes;
    w.eventLimit=a.eventLimit??w.eventLimit;
    w.groupMinutes=a.groupMinutes??w.groupMinutes??w.minutes;
    w.batchSize=a.batchSize??w.batchSize??(w.platform==='elastic'?100:20);
    active.set(w.id,w);
    run(w,a).catch(e=>{w.error=errorCode(e);w.diagnostic=explainToolError(w.error,e?.details)}).finally(()=>{
      recoverInterrupted(w);
      active.delete(w.id);
      try{save(key(w.id),w)}finally{release()}
    }).catch(e=>{w.error=errorCode(e);w.diagnostic=explainToolError(w.error,e?.details)});
    return summary(w);
  }
  if(a.step==='record'){
    const rejected=record(w,a);
    if(a.responseProfile==='guided')return {...summary(w),rejected};
  }
  const selected=select(w,a);
  if(a.responseProfile==='guided'&&['clusters','evidence'].includes(a.step)){
    const rank=r=>r.verification?.signals?.length?4:r.verification?.outlier||r.verification?.rareEvents?3:r.verification?.comparisonGap||r.contextSampled?2:0;
    selected.sort((a,b)=>rank(b)-rank(a));
  }
  if(a.step==='evidence') {
    if(a.compact) {
      const rows=selected.filter(row=>!a.state||row.state===a.state);
      const result=page(rows,a);
      result.rows=result.rows.map(row=>{
        const data=['pending','running'].includes(row.state)?null:read(evidenceKey(w,row));
        const source=data?.original?._source;
        const sample=source??data?.events?.[0]?._source;
        if(w.platform==='qradar')return {
          id:row.id,verification:compactCheck(row.verification),state:row.state,behaviorId:row.behaviorId,rule:row.rule,count:row.count,
          warning:row.warning,truncated:row.truncated,contextSampled:row.contextSampled,contextTotal:row.contextTotal,offenseSample:data?.events?.[0],
          sharedGroupCount:data?.shared?.rows?.length
        };
        const keys=['@timestamp','host.name','user.name','source.ip','destination.ip','cliIP',
          'event.action','event.code','process.name','process.parent.name','process.command_line',
          'winlog.event_data.LogonType','event.outcome','url.query','url.original','url.path','reqPath','http.response.status_code','statusCode','akamai.siem.rule_actions','rule.name'];
        const facts={};
        for(const key of keys) {
          const value=sample && field(sample,key);
          if(value!=null)facts[key]=typeof value==='string'&&value.length>250?value.slice(0,250)+'…':value;
        }
        return {id:row.id,verification:compactCheck(row.verification),state:row.state,behaviorId:row.behaviorId,rule:row.rule,original:!!source,
          count:row.count,linkType:row.linkType,contextSampled:row.contextSampled,contextTotal:row.contextTotal,truncated:row.truncated,warning:row.warning,facts};
      });
      return {...result,revision:w.revision};
    }
    const row=a.ids?.length ? selected[0] : selected.find(r=>r.state==='review')??selected[0];
    return evidence(w,row,a);
  }
  const state=summary(w);
  if(a.step==='clusters') {
    if(a.compact) {
      const groups=new Map();
      for(const row of selected) {
        if(a.state && row.state!==a.state)continue;
        const v=row.verification;
        const groupKey=v?.chainId??('unverified:'+(row.behaviorId??row.clusterId??row.id));
        if(!groups.has(groupKey))groups.set(groupKey,{
          chainId:v?.chainId,differences:v?.differences,comparisonGap:v?.comparisonGap,
          behaviorId:v?.chainId?undefined:row.behaviorId,clusterId:v?.chainId||row.behaviorId?undefined:row.clusterId,
          rule:row.rule,sampleId:row.id,count:0,states:{},flagged:0,withoutOriginal:0,outliers:0,danger:0
        });
        const group=groups.get(groupKey);
        group.count++;
        if(row.verification?.outlier)group.outliers++;
        if(row.verification?.signals.length)group.danger++;
        group.states[row.state]=(group.states[row.state]??0)+1;
        if(row.warning||row.truncated||row.contextSampled)group.flagged++;
        if(w.platform==='elastic'&&!row.original)group.withoutOriginal++;
      }
      return {revision:w.revision,states:summary(w).states,workloadId:w.id,clusterStats:w.clusterStats,...page([...groups.values()],a)};
    }
    return {...state,chains:page(chainGroups(selected),a),...page(clusters(selected),a)};
  }
  if(a.step==='status'||a.step==='report'||a.step==='finalize') {
    const rows=selected.filter(r=>!a.state||r.state===a.state);
    const verdicts={};
    for(const r of rows) {
      const verdict=r.report?.verdict??'unresolved';
      verdicts[verdict]=(verdicts[verdict]??0)+1;
    }
    if(a.compact && a.step==='status' && !a.ids && !a.chainId && !a.clusterId && !a.behaviorId && !a.state) {
      const {running,states,outstanding,workloadId,unique,total,flagged,clusterStats,error,diagnostic,next,warnings,coverageVerified,partial,inventoryMatched,clusterFallback,clusterDiagnostic}=state;
      return {delta:state.delta,autoTrace:state.autoTrace,evidenceComplete:state.evidenceComplete,revision:state.revision,evidenceCoverage:state.evidenceCoverage,workloadId,running,states,outstanding,unique,total,flagged,clusterStats,verdicts,error,diagnostic,next,warnings,coverageVerified,partial,inventoryMatched,clusterFallback,clusterDiagnostic};
    }
    const result=page(rows,a);
    if(a.compact)result.rows=result.rows.map(({id,verification,state,behaviorId,rule,warning,diagnostic,truncated,linkType,contextSampled,contextTotal,report})=>
      ({id,verification:compactCheck(verification),state,behaviorId,rule,warning,diagnostic,truncated,linkType,contextSampled,contextTotal,verdict:report?.verdict,protection:report?.protection,impact:report?.impact,gap:report?.gap,priority:report?.priority}));
    return {...state,verdicts,...result};
  }
  return state;
}
