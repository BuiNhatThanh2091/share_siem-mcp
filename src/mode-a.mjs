import {chainGroups,compactCheck} from './behavior-chains.mjs';
import {verifyXql,validXqlRow,checkRawRisk} from './verify-xsiam.mjs';
import {coverage,validateFinding} from './verification.mjs';
import {timeGroups} from './time-groups.mjs';
import {randomUUID} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {validateBatch} from './findings.mjs';
import {profiles,requirements} from './profiles.mjs';
import {z} from 'zod';
import {issues} from './web.mjs';
import {xql,agentic} from './ocb.mjs';
import {executeXsiamRestOperation} from './xsiam-rest.mjs';
import {save,read,hash,atomic,lookup,remember} from './journal.mjs';

const tenant='ocb',active='mode-a-active',key=id=>['mode-a',id];
const registry='mode-a-workloads';
function listIds(){
 return [...new Set([...(read(registry)||[]),read(active)].filter(Boolean))];
}
const inProgress=j=>['RUNNING','PENDING'].includes(j.state);
const unfinished=j=>inProgress(j)||j.state==='QUEUED';
const local=ms=>Number.isFinite(ms)?new Date(ms+7*3600000).toISOString().replace('Z','+07:00'):null;
const iso=ms=>new Date(ms).toISOString().replace(/\.\d+Z$/,'Z');
const text=z.string().trim().min(1);
const ids=z.array(text).min(1);
export const schema={
 behaviorProfile:z.enum(Object.keys(profiles)).optional(),requiredFields:z.array(text).max(32).optional(),
 step:z.enum(['guide','list','begin','status','raw','submit','poll','evidence','record','report','finalize','resume','pause']),
 browserSource:z.enum(['cdp','edge_extension']).optional(),
 concurrency:z.number().int().positive().optional(),workloadId:text.optional(),windowMinutes:z.number().int().min(1).max(1440).optional(),
 groupMinutes:z.number().int().positive().optional(),eventLimit:z.number().int().positive().optional(),
 splitBudget:z.number().int().nonnegative().optional(),
 refresh:z.boolean().optional(),fullView:z.boolean().optional(),compact:z.boolean().optional(),
 depth:z.enum(['normal','deeper','redo']).optional(),
 issueIds:ids.optional(),chainId:text.optional(),jobId:text.optional(),offset:z.number().int().nonnegative().optional(),
 limit:z.number().int().min(1).max(100).optional(),
 queries:z.array(z.object({issueIds:ids,query:text,timeRange:text.optional(),splitOnTruncate:z.boolean().optional()})).optional(),
 agenticPrompt:text.optional(),
 findings:z.array(z.object({issueId:text,jobId:text.optional(),deepObserved:text.optional(),observed:text.optional(),evidenceRef:text.optional(),justification:text.optional(),benignEvidence:text.optional(),verdict:z.enum(['TP','FP','Indeterminate']),
 behavior:text,protection:text.optional(),outcome:text,impact:text,priority:text,evidence:text,
 rowIndex:z.number().int().nonnegative().optional(),gap:text.optional()})).min(1).optional()
};

function summary(w,{offset=0,limit=20,compact=false,step}={}){
 const outstanding=w.items.filter(i=>!i.report);
 const pending=w.jobs.filter(unfinished);
 const covered=new Set(w.jobs.filter(j=>j.kind==='XQL'&&!j.deepFor&&j.state==='COMPLETE'&&!j.truncated).flatMap(j=>j.matchedIds??[]));
 const missing=w.items.filter(i=>(!i.report||i.report.warnings?.length)&&!covered.has(i.issueId));
 const review=w.items.filter(i=>!i.report||i.report.warnings?.length);
 const verdicts={TP:0,FP:0,Indeterminate:0};
 for(const item of w.items)if(item.report)verdicts[item.report.verdict]++;
 const warnings=[
 ...w.items.filter(i=>['MISSING','PARTIAL','UNAVAILABLE'].includes(i.raw)).map(i=>i.issueId+' RAW_'+i.raw),
 ...w.items.filter(i=>i.report?.gap).map(i=>i.issueId+' EVIDENCE_GAP'),
 ...(!w.coverageVerified?['INVENTORY_INCOMPLETE']:[]),
 ...(!w.filterTextVerified?['FILTER_TEXT_UNVERIFIED']:[]),
 ...(outstanding.length?['MISSING_FINDINGS']:[]),
 ...(pending.length?['JOBS_REMAIN']:[]),
 ...w.jobs.filter(j=>j.truncated && j.ids.some(id=>!covered.has(id))).map(j=>j.id+' XQL_TRUNCATED'),
 ...w.jobs.filter(j=>['FAILED','STALLED','UNCERTAIN'].includes(j.state)).map(j=>j.id+' '+j.state),
 ...w.items.flatMap(i=>(i.report?.warnings||[]).map(reason=>i.issueId+' '+reason))
 ];
 const uncertain=w.jobs.filter(j=>j.state==='UNCERTAIN');
 const nextAction=w.closed?'REPORT':pending.length?'POLL':uncertain.length?'VERIFY_SUBMISSION':missing.length?'SUBMIT_XQL':review.length?'REVIEW_AND_RECORD':'FINALIZE';
 const xqlJobs=w.jobs.filter(j=>j.kind==='XQL');
 const chains=chainGroups(w.items);
 const stats={chainCount:chains.length,verification:coverage(w.items),xqlJobs:xqlJobs.length,sharedJobs:xqlJobs.filter(j=>j.ids.length>1).length,
   truncatedJobs:xqlJobs.filter(j=>j.truncated).length,splitJobs:xqlJobs.filter(j=>j.parentJobId).length,
   executions:xqlJobs.filter(j=>j.remoteId).length,pollCalls:w.pollCalls??0};
 if(compact){
   const states={};
   for(const job of w.jobs)states[job.state]=(states[job.state]??0)+1;
   const page=step==='status'||step==='begin';
   return {revision:w.revision,workloadId:w.id,stats,scope:w.scope??'window',from:local(w.from),to:local(w.to),uiTotal:w.uiTotal,
     closed:!!w.closed,coverageVerified:w.coverageVerified,total:w.items.length,reused:w.items.filter(i=>i.reused).length,
     verdicts,remainingCount:outstanding.length,needsXqlCount:missing.length,states,nextAction,
     partial:warnings.length>0,warningCount:warnings.length,warnings:warnings.slice(offset,offset+limit),
     jobCount:w.jobs.length,clusterCount:w.clusters.length,
     jobs:page?w.jobs.slice(offset,offset+limit).map(({id,state,kind,count,truncated,error,parentJobId,deepFor})=>({id,state,kind,count,truncated,error,parentJobId,deepFor})):undefined,
     chains:page?chains.slice(offset,offset+limit).map(({ids,...c})=>({...c,count:ids.length,sampleId:ids[0]})):undefined,
     clusters:page?w.clusters.slice(offset,offset+limit):undefined,
     remaining:page?review.slice(offset,offset+limit).map(({issueId,verification,host,rule,name,time,raw})=>({issueId,verification:compactCheck(verification),host,rule,name,time:local(time),raw,needsXql:!covered.has(issueId)})):undefined,
     more:page&&offset+limit<Math.max(chains.length,w.jobs.length,w.clusters.length,review.length,warnings.length)};
 }
 return {revision:w.revision,workloadId:w.id,scope:w.scope??'window',concurrency:w.concurrency??3,paused:!!w.paused,closed:!!w.closed,warnings,partial:warnings.length>0,missingTimeIds:w.missingTimeIds||[],verdicts,from:local(w.from),to:local(w.to),uiTotal:w.uiTotal,filterTextVerified:w.filterTextVerified,
 stats,coverageVerified:w.coverageVerified,total:w.items.length,reused:w.items.filter(i=>i.reused).length,
 completed:w.items.length-outstanding.length,missingIds:outstanding.map(i=>i.issueId),
 needsXql:missing.map(i=>i.issueId),pending:pending.map(j=>j.id),nextAction,
 jobs:w.jobs.map(({id,kind,ids,state,count,error,remoteId,truncated,parentJobId})=>({id,kind,ids,state,count,error,remoteId,truncated,parentJobId})),
 chains,clusters:w.clusters,canFinalize:true,
 remaining:outstanding.slice(offset,offset+limit).map(({version,time,...i})=>({...i,time:local(time)})),
 more:offset+limit<outstanding.length};
}
function checkpoint(w){save(key(w.id),w)}
function beginItem(row,depth){
 const version=hash(row);
 const prev=lookup({platform:'xsiam',tenant,id:row.issueId});
 const reused=Date.now()-prev.recordedAt<300000&&!!prev.report?.verification?.parts&&!prev.report.verification.comparisonGap&&prev.report?.verification?.linked===true&&!prev.report.verification.signals.length&&!prev.report.verification.outlier&&!prev.report.verification.partial&&!!prev.report?.evidenceRef&&prev.report?.verdict==='FP'&&!prev.report?.gap&&depth==='normal'&&prev.version===version&&!!prev.report?.xqlExecution&&!prev.report?.warnings?.length;
 return {...row,version,reused,verification:reused?prev.report.verification:undefined,priorWorkload:prev.report?.workloadId,report:reused?prev.report:null};
}
function groups(items,minutes){
 const clusters=new Map();
 for(const r of items.filter(i=>!i.report)){
 const anchor=[r.host,r.user];
 const k=hash([r.product,r.rule||r.name,...anchor,anchor.some(Boolean)?null:r.causality||r.issueId]);
 if(!clusters.has(k))clusters.set(k,[]);
 clusters.get(k).push(r);
 }
 return [...clusters.values()].flatMap(rows=>timeGroups(rows,r=>r.time,minutes).map(group=>group.map(r=>r.issueId)));
}
async function raw(w,requested){
 const targets=w.items.filter(i=>(!requested||requested.includes(i.issueId))&&
   (requested||i.raw!=='FOUND')&&/^\d+$/.test(i.issueId));
 for(let n=0;n<targets.length;n+=100){
 const batch=targets.slice(n,n+100);
 try{
 const r=await executeXsiamRestOperation({operation:'get_alert_multi_events',issueIds:batch.map(i=>Number(i.issueId))});
 for(const item of batch){
 const alert=r.reply?.alerts?.find(a=>String(a.alert_id)===item.issueId);
 item.raw=alert&&!r.hasMore?'FOUND':alert?'PARTIAL':'MISSING';
 const rawVersion=alert&&!r.hasMore?hash(alert):null;
 if(item.reused&&(!rawVersion||rawVersion!==item.report.rawVersion)){
   item.reused=false;item.report=null;item.verification=undefined;
 }
 item.rawVersion=rawVersion;
 if(alert){
   save(['raw',w.id,item.issueId],alert);
   checkRawRisk(w,item,alert);
   item.rawChecked=true;
 }
 }
 }catch{
   for(const item of batch){
     item.raw='UNAVAILABLE';
     if(item.reused){item.reused=false;item.report=null;item.verification=undefined}
   }
 }
 checkpoint(w);
 }
}
// One browser tab cannot be reloaded twice at once. Only sequence the snapshot, never the investigations.
let viewRead=Promise.resolve();
function inventory(options){
 const next=viewRead.then(()=>issues(options));
 viewRead=next.then(()=>{},()=>{});
 return next;
}
async function begin(a){
 if(a.fullView && a.windowMinutes!=null)throw Error('CHOOSE_FULL_VIEW_OR_WINDOW');
 const inv=await inventory({limit:Number.MAX_SAFE_INTEGER,windowMinutes:a.fullView?undefined:a.windowMinutes??60,
   refresh:a.refresh??(!a.fullView&&a.browserSource!=='edge_extension'),fullScan:true,browserSource:a.browserSource});
 const items=inv.rows.map(r=>beginItem(r,requirements(a).length?'redo':a.issueIds&&!a.issueIds.includes(r.issueId)?'normal':a.depth??'normal'));
 const w={id:randomUUID(),requiredFields:requirements(a),browserSource:a.browserSource,from:inv.from,to:inv.to,uiTotal:inv.uiTotal,coverageVerified:inv.coverageVerified&&inv.filtersUnchanged,missingTimeIds:inv.missingTimeIds,concurrency:a.concurrency??3,
 groupMinutes:a.groupMinutes??15,eventLimit:a.eventLimit??1000,splitBudget:a.splitBudget??Math.max(2,Math.ceil(Math.sqrt(items.length))),scope:a.fullView?'view':'window',filterTextVerified:inv.filterTextVerified,items,clusters:groups(items,a.groupMinutes??15),jobs:[]};
 atomic(()=>{checkpoint(w);save(registry,[w.id,...listIds()]);save(active,w.id)});
 await raw(w);
 const changed=new Set(w.items.filter(i=>!i.reused).map(i=>JSON.stringify([i.product,i.rule||i.name,i.host,i.user])));
 for(const item of w.items)if(item.reused&&changed.has(JSON.stringify([item.product,item.rule||item.name,item.host,item.user]))){
   item.reused=false;item.report=null;item.verification=undefined;
 }
 w.clusters=groups(w.items,w.groupMinutes);
 checkpoint(w);
 if(w.jobs.length)await drain(w);
 return summary(w,a);
}
function planJobs(w,a){
 const jobs=[];
 for(const task of a.queries||[]){
 const selected=[...new Set(task.issueIds)].sort();
 const rows=selected.map(id=>w.items.find(i=>i.issueId===id&&(!i.report||i.report.warnings?.length)));
 if(rows.some(r=>!r))throw Error('ISSUE_UNKNOWN_OR_ALREADY_RECORDED');
 if(w.jobs.some(j=>j.state==='UNCERTAIN'&&j.ids.some(id=>selected.includes(id))))throw Error('VERIFY_SUBMISSION_FIRST');
 const times=rows.map(i=>i.time);
 if(!task.timeRange && !times.every(Number.isFinite))throw Error('EXPLICIT_XQL_RANGE_REQUIRED');
 const padding=(w.groupMinutes??15)*60000;
 const range=task.timeRange||iso(Math.min(...times)-padding)+' to '+iso(Math.max(...times)+padding);
 const [start,end]=range.split(' to ').map(Date.parse);
 if(!Number.isFinite(start)||!Number.isFinite(end)||end<=start)throw Error('INVALID_XQL_RANGE');
 const signature=hash([selected,task.query,range]);
 if([...w.jobs,...jobs].some(j=>j.signature===signature&&!['FAILED','STALLED'].includes(j.state)))continue;
 const shared=jobs.find(j=>j.query===task.query && j.timeRange===range && j.splitOnTruncate===!!task.splitOnTruncate);
 if(shared){
   shared.ids=[...new Set([...shared.ids,...selected])].sort();
   shared.signature=hash([shared.ids,task.query,range]);
   continue;
 }
 jobs.push({id:randomUUID(),kind:'XQL',ids:selected,query:task.query,timeRange:range,signature,splitOnTruncate:!!task.splitOnTruncate});
 }
 if(a.agenticPrompt){
 if(w.jobs.some(j=>j.kind==='AGENTIC'))throw Error('ONE_AGENTIC_PER_WORKLOAD_POLL_EXISTING');
 jobs.unshift({id:randomUUID(),kind:'AGENTIC',prompt:a.agenticPrompt,ids:jobs.length?[...new Set(jobs.flatMap(j=>j.ids))]:w.items.filter(i=>!i.report).map(i=>i.issueId)});
 }
 for(const job of jobs)job.state='QUEUED';
 return jobs.filter(job=>!job.signature||!w.jobs.some(old=>old.signature===job.signature&&!['FAILED','STALLED'].includes(old.state)));
}
// Only split explicitly marked event queries. Aggregations can change meaning across windows.
function splitWindow(w,job){
 const [start,end]=job.timeRange.split(' to ').map(Date.parse);
 if(end-start<2000)return;
 const budget=w.splitBudget??Math.max(2,Math.ceil(Math.sqrt(w.items.length)));
 if(w.jobs.filter(j=>j.parentJobId).length+2>budget)return;
 const midpoint=Math.floor((start+end)/2000)*1000;
 const times=new Map(w.items.map(i=>[i.issueId,i.time]));
 for(const [from,to] of [[start,midpoint],[midpoint,end]]){
   const ids=job.ids.filter(id=>Number.isFinite(times.get(id))&&times.get(id)>=from&&times.get(id)<to);
   if(!ids.length)continue;
   const timeRange=iso(from)+' to '+iso(to);
   const signature=hash([ids,job.query,timeRange]);
   if(w.jobs.some(j=>j.signature===signature))continue;
   w.jobs.push({id:randomUUID(),parentJobId:job.id,splitOnTruncate:true,kind:'XQL',ids,query:job.query,timeRange,signature,state:'QUEUED'});
 }
}
async function execute(w,j){
 let accepting=true,timer;
 const onStart=id=>{if(accepting){j.remoteId=id;checkpoint(w)}};
 const old=j.remoteId;
 j.state='RUNNING';j.started??=Date.now();checkpoint(w);
 try{
 const remaining=300000-(Date.now()-j.started);
 if(remaining<=0)throw Error('JOB_DEADLINE');
 const deadline=new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('JOB_DEADLINE')),remaining)});
 const operation=j.kind==='XQL'
 ?xql({query:j.query,timeRange:j.timeRange,executionId:old,onStart,attempts:6,limit:w.eventLimit??1000,browserSource:w.browserSource})
 :agentic({prompt:j.prompt,threadId:old,readExisting:!!old,onStart,browserSource:w.browserSource});
 const result=await Promise.race([operation,deadline]);
 j.remoteId=result.id||result.threadId||j.remoteId;
 if(j.kind==='XQL' && result.state==='STATUS_040_OK'){
   verifyXql(w,j,result,item=>read(['raw',w.id,item.issueId]));
 }
 j.count=result.count;j.truncated=result.truncated;
 save(['job',w.id,j.id],result);
 if(result.state==='STATUS_040_OK'||result.state==='COMPLETE')j.state='COMPLETE';
 else if(result.state==='FAILED')j.state='FAILED';
 else j.state='PENDING';
 if(j.state==='COMPLETE'&&j.truncated&&j.splitOnTruncate)splitWindow(w,j);
 if(j.kind==='AGENTIC'&&j.state==='PENDING'){
 const fingerprint=hash(result.responseText||'');
 if(fingerprint!==j.progress){j.progress=fingerprint;j.changed=Date.now()}
 else if(Date.now()-j.changed>=120000)j.state='STALLED';
 }
 delete j.error;
 }catch(e){
 j.error=String(e.message).split(':')[0].slice(0,80);
 if(j.error==='JOB_DEADLINE')j.state=j.remoteId?'STALLED':'UNCERTAIN';
 else if(!j.remoteId&&/TIMEOUT|DISPATCH_UNCERTAIN|CONNECTION_LOST|FETCH_FAILED/.test(j.error))j.state='UNCERTAIN';
 else j.state=j.remoteId&&!/XQL_EXECUTION_ERROR/.test(j.error)?'PENDING':'FAILED';
 }finally{
 if(j.deepFor){
   const v=w.items.find(i=>i.issueId===j.deepFor)?.verification;
   if(v)v.deep=j.deepResult??j.state;
 }
 accepting=false;clearTimeout(timer);checkpoint(w)}
}
function record(w,a){
 if(!a.findings)throw Error('FINDINGS_REQUIRED');
 const results=new Map();
 const {valid:checked,rejected}=validateBatch(a,'issueId',f=>{
 const item=w.items.find(i=>i.issueId===f.issueId);
 if(!item||(item.report&&!item.report.warnings?.length))throw Error('ISSUE_UNKNOWN_OR_ALREADY_RECORDED');
 if(w.jobs.some(j=>unfinished(j)&&j.ids.includes(f.issueId)))throw Error('WAIT_FOR_VERIFICATION '+f.issueId);
 const linked=w.jobs.filter(j=>j.kind==='XQL'&&j.state==='COMPLETE'&&j.ids.includes(f.issueId));
 const job=linked.find(j=>j.id===(f.jobId??item.verification?.jobId));
 if(job&&!results.has(job.id))results.set(job.id,read(['job',w.id,job.id]));
 const result=results.get(job?.id);
 const warnings=[];
 if(!job||result?.state!=='STATUS_040_OK')warnings.push('XQL_NOT_VERIFIED');
 if(result?.truncated)warnings.push('XQL_TRUNCATED');
 if(f.verdict==='Indeterminate'&&!f.gap)warnings.push('GAP_UNSPECIFIED');
 let rowIndex=f.rowIndex??item.verification?.rowIndex;
 const deepJob=w.jobs.find(j=>j.id===item.verification?.deepJobId&&j.deepFor===item.issueId&&j.deepResult==='complete');
 const deepRows=deepJob?read(['job',w.id,deepJob.id])?.rows?.filter(r=>
   r.actor_process_causality_id===deepJob.cause&&(!r.agent_hostname||!item.host||
     String(r.agent_hostname).toLowerCase()===String(item.host).toLowerCase())):[];
 validateFinding(f,item.verification,f.issueId,[result?.rows?.[rowIndex]],deepRows);
 if(!validXqlRow(w,item,job,result,rowIndex)){
   if(f.verdict!=='Indeterminate')throw Error('ISSUE_ROW_UNVERIFIED '+f.issueId);
   warnings.push('ISSUE_ROW_UNVERIFIED');
   rowIndex=undefined;
 }
 if(item.verification?.comparisonGap)warnings.push('CHAIN_COMPARISON_GAP');
 if(item.verification?.signals.length&&item.verification.deep!=='complete')warnings.push('DANGER_TRACE_INCOMPLETE');
 if(f.verdict!=='Indeterminate'&&result?.rows?.length===0)warnings.push('NO_XQL_ROWS');
 return [item,{...f,rawVersion:item.rawVersion,verification:item.verification,rowIndex,jobId:job?.id??f.jobId,xqlExecution:job?.remoteId,warnings,investigatedAt:local(Date.now()),workloadId:w.id}];
 });
 if(checked.length)atomic(()=>{
 for(const [i,report] of checked){i.report=report;remember('xsiam',tenant,i.issueId,i.version,report)}
 checkpoint(w);
 });
 return rejected;
}
async function drain(w){
 const slots=(w.concurrency??3)-w.jobs.filter(inProgress).length;
 const batch=w.jobs.filter(j=>j.state==='QUEUED').slice(0,Math.max(0,slots));
 await Promise.all(batch.map(j=>execute(w,j)));
}
function report(w,a){
 const start=a.offset??0,end=start+(a.limit??20);
 if(a.compact)return {...summary(w,a),rows:w.items.slice(start,end).map(i=>({
   issueId:i.issueId,verification:compactCheck(i.verification),reused:i.reused,verdict:i.report?.verdict,priority:i.report?.priority,protection:i.report?.protection,impact:i.report?.impact,gap:i.report?.gap,
   warnings:i.report?.warnings,jobId:i.report?.jobId})),more:end<w.items.length};
 return {...summary(w,a),rows:w.items.slice(start,end).map(i=>({issueId:i.issueId,time:local(i.time),reused:i.reused,...(i.report||{state:'NOT_INVESTIGATED'})})),more:end<w.items.length};
}
async function action(a){
 if(a.step==='begin')return begin(a);
 const id=a.workloadId;
 const w=id&&read(key(id));
 if(!w)throw Error('WORKLOAD_NOT_FOUND');
 const offset=a.offset??0,limit=a.limit??20;
 if(a.step==='evidence'){
 if(a.jobId){
 const j=w.jobs.find(j=>j.id===a.jobId);
 if(!j)throw Error('JOB_NOT_FOUND');
 const result=read(['job',w.id,j.id]);
 if(a.compact && result?.rows){
   const rows=result.rows.slice(offset,offset+limit).map((row,index)=>({
     rowIndex:offset+index,fields:Object.fromEntries(Object.entries(row).slice(0,20).map(([k,v])=>
       [k,typeof v==='string'&&v.length>240?v.slice(0,240)+'…':v]))
   }));
   return {jobId:j.id,state:j.state,count:j.count,truncated:j.truncated,rows,more:offset+limit<result.rows.length};
 }
 return {job:j,result:result?.rows?{...result,rows:result.rows.slice(offset,offset+limit),rowOffset:offset}:result};
 }
 const items=w.items.filter(i=>(!a.chainId||a.chainId===i.verification?.chainId)&&(!a.issueIds||a.issueIds.includes(i.issueId))).slice(offset,offset+limit);
 if(a.compact)return items.map(({issueId,verification,host,user,causality,name,rule,raw,time,report})=>
   ({issueId,verification:compactCheck(verification),host,user,causality,name,rule,rawState:raw,time:local(time),verdict:report?.verdict}));
 return items.map(i=>({issueId:i.issueId,verification:i.verification,raw:read(['raw',w.id,i.issueId]),report:i.report}));
 }
 if(a.step==='report')return report(w,a);
 if(a.step==='status')return summary(w,a);
 if(a.step==='finalize'){
 w.closed=!w.jobs.some(j=>unfinished(j)||j.state==='UNCERTAIN')&&!w.items.some(i=>!i.report||i.report.warnings?.length)&&w.coverageVerified;
 w.reportedAt=Date.now();checkpoint(w);
 return report(w,a);
 }
 if(w.closed&&a.step!=='resume')return report(w,a);
 if(a.concurrency)w.concurrency=a.concurrency;
 if(a.splitBudget!=null)w.splitBudget=a.splitBudget;
 if(a.eventLimit)w.eventLimit=a.eventLimit;
 if(a.step==='pause'){w.paused=true;checkpoint(w);return summary(w,a)}
 if(a.step==='resume'||a.step==='submit'){w.closed=false;w.paused=false}
 if(a.step==='raw'){await raw(w,a.issueIds);if(!w.paused)await drain(w)}
 if(a.step==='submit'){
 const jobs=planJobs(w,a);
 w.jobs.push(...jobs);checkpoint(w);
 await drain(w);
 }
 if(a.step==='poll'||a.step==='resume'){
 if(a.step==='resume'&&a.jobId){
   const target=w.jobs.find(j=>j.id===a.jobId);
   if(!target)throw Error('JOB_NOT_FOUND');
   if(target.state==='STALLED'&&target.remoteId){
     target.state='PENDING';
     target.started=Date.now();
     target.changed=target.started;
   }
 }
 w.pollCalls=(w.pollCalls??0)+1;
 const jobs=w.jobs.filter(j=>['PENDING','RUNNING','UNCERTAIN'].includes(j.state));
 for(const j of jobs)if(!j.remoteId)j.state='UNCERTAIN';
 checkpoint(w);
 const ready=jobs.filter(j=>j.remoteId);
 const concurrency=w.concurrency??3;
 for(let i=0;i<ready.length;i+=concurrency){
   await Promise.all(ready.slice(i,i+concurrency).map(j=>execute(w,j)));
 }
 if(!w.paused)await drain(w);
 }
 if(a.step==='record'){
   const rejected=record(w,a);
   if(a.responseProfile==='guided')return {...summary(w,a),rejected};
 }
 return summary(w,a);
}
// Serialize changes to the same snapshot only. Other workloads can run immediately.
import {exclusive} from './lock.mjs';
const queues=new Map();
export function workloadSource(a){
 if(['begin','guide','list'].includes(a.step))return;
 const open=a.workloadId?[]:listIds().filter(id=>!read(key(id))?.closed);
 const id=a.workloadId||(open.length===1?open[0]:open.length?null:read(active));
 if(!id)throw Error('SPECIFY_WORKLOAD_ID_FROM_LIST');
 a.workloadId=id;
 return read(key(id))?.browserSource??'cdp';
}
export function modeA(a){
 if(a.step==='guide')return {prompt:readFileSync(new URL('../PROMPT_MODE_A.md',import.meta.url),'utf8')};
 if(a.step==='list')return listIds().slice(a.offset??0,(a.offset??0)+(a.limit??20)).map(id=>{
 const w=read(key(id));
 return {workloadId:id,from:local(w.from),to:local(w.to),closed:!!w.closed,paused:!!w.paused,remaining:w.items.filter(i=>!i.report).length};
 });
 if(a.step==='begin')return action(a);
 const open=a.workloadId?[]:listIds().filter(id=>!read(key(id))?.closed);
 const id=a.workloadId||(open.length===1?open[0]:open.length?null:read(active));
 if(!id)throw Error('SPECIFY_WORKLOAD_ID_FROM_LIST');
 const run=()=>action({...a,workloadId:id});
 if(['status','evidence','report'].includes(a.step))return run();
 const op=(queues.get(id)||Promise.resolve()).catch(()=>{}).then(()=>exclusive(['xsiam',id],run));
 queues.set(id,op);
 return op.finally(()=>{if(queues.get(id)===op)queues.delete(id)});
}
