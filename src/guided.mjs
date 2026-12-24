import {hash} from './journal.mjs';
import {appendFileSync,mkdirSync,readFileSync,readdirSync} from 'node:fs';
import {randomUUID} from 'node:crypto';

const dir=new URL('./',import.meta.url);
export const buildId=hash(readdirSync(dir).filter(x=>x.endsWith('.mjs')).sort().map(x=>[x,readFileSync(new URL(x,dir),'utf8')])).slice(0,16);
export const contractVersion=2;
const runId=randomUUID();
const failures=new Map();
export function guidedFailure(tool,input,code){
 const id=input.workloadId??input.investigationId;
 const key=hash([tool,id,input.step,code]);
 const count=(failures.get(key)??0)+1;
 failures.set(key,count);
 if(failures.size>256)failures.delete(failures.keys().next().value);
 const retry=id&&count<3&&['status','report','evidence','clusters'].includes(input.step)&&
   ['SIEM_TIMEOUT','SIEM_NETWORK_ERROR','EDGE_CONNECTION_LOST','EDGE_TAB_CHANGED','RESOURCE_BUSY_RELOAD_STATUS'].includes(code);
 return {buildId,contractVersion,stage:input.step,revision:null,error:code,warnings:[code],terminal:false,
   stopReason:retry?null:'CHECK_SOURCE_OR_RECONCILE',next:retry?{tool,arguments:input,retryAfterMs:500*count}:null};
}
export function measure(tool,start,text,ok){
 if(process.env.SIEM_METRICS!=='1')return;
 try{
  const data=new URL('../data/',dir);
  mkdirSync(data,{recursive:true});
  appendFileSync(new URL('metrics.ndjson',data),JSON.stringify({runId,buildId,tool,ok,ms:Math.round(performance.now()-start),bytes:Buffer.byteLength(text)})+'\n');
 }catch{ /* telemetry cannot change operation outcome */ }
}
export function guided(tool,input,value){
 const r=Array.isArray(value)?{rows:value}:value;
 const id=r.workloadId??input.workloadId;
 const investigationId=r.investigationId??input.investigationId;
 for(const code of ['SIEM_TIMEOUT','SIEM_NETWORK_ERROR','EDGE_CONNECTION_LOST','EDGE_TAB_CHANGED','RESOURCE_BUSY_RELOAD_STATUS'])
   failures.delete(hash([tool,id??investigationId,input.step,code]));
 const stage=input.step??input.stage??input.action??'guide';
 const base={responseProfile:'guided'};
 let next=null,stopReason=null,terminal=false;
 function go(step,extra={},requiredInput,retryAfterMs){
   next={tool,arguments:{...base,...(id?{workloadId:id}:{}),step,...extra},requiredInput,retryAfterMs};
 }
 const paged=r.more||Array.isArray(value)&&value.length===(input.limit??20);
 if(paged&&id&&['report','finalize','evidence','clusters'].includes(stage)){
   const {offset=0,ifSnapshotId,...args}=input;
   go(stage==='finalize'?'report':stage,{...args,step:stage==='finalize'?'report':stage,offset:r.nextOffset??offset+(input.limit??20)});
 }else if(tool==='thehive_investigate'){
   const ref=(r.required??r.missing)?.[0];
   if(r.state==='NEED_EVIDENCE')stopReason='CHECK_SOURCE';
   else if(ref)go('trace',{caseId:input.caseId,customer:input.customer,investigationId,reference:ref});
   else stopReason=r.state==='NEED_EVIDENCE'?'CHECK_SOURCE':'CHECK_USER_INTENT';
 }else if(id){
   if(stage==='finalize'||stage==='report'){
     terminal=tool==='xsiam_mode_a'?r.closed===true&&!r.partial:
       r.inventoryMatched===true&&!r.partial&&!r.running&&(!r.autoTrace&&r.autoTrace!==undefined||r.outstanding===0&&r.evidenceComplete===true);
     stopReason=terminal?'COMPLETE':'PARTIAL_REVIEW_GAPS';
   }else if(r.running)go('status',{afterRevision:r.revision,waitMs:3000},undefined,1000);
   else if(stage==='evidence'){
     if(!r.rows?.length&&!r.item&&!r.result)stopReason='NO_EVIDENCE_CHECK_SCOPE';
     else go('record',{},['findings']);
   }
   else if(r.rejected?.length){
     const ids=r.rejected.filter(x=>!['UNKNOWN_ID','ALREADY_RECORDED','ISSUE_UNKNOWN_OR_ALREADY_RECORDED'].includes(x.code)).map(x=>x.id??x.issueId);
     if(ids.length)go('evidence',tool==='xsiam_mode_a'?{issueIds:ids}:{ids});
     else stopReason='CHECK_REJECTED_SCOPE';
   }
   else if(r.nextAction==='VERIFY_SUBMISSION')stopReason='RECONCILE_UNCERTAIN_JOB';
   else if(r.nextAction==='SUBMIT_XQL')go('submit',{},['queries']);
   else if(r.nextAction==='POLL')go('poll',{},undefined,1500);
   else if(r.nextAction==='REVIEW_AND_RECORD'){
     const issueIds=r.remaining?.filter(i=>!i.needsXql).map(i=>i.issueId).slice(0,10);
     if(issueIds?.length)go('evidence',{issueIds});
     else go('status');
   }
   else if(r.nextAction==='REPORT')go('report');
   else if(r.nextAction==='FINALIZE'||r.next==='finalize')go('finalize');
   else if(r.states?.review)go(stage==='clusters'?'evidence':'clusters',{state:'review',compact:true});
   else if(r.error||r.states?.missing)stopReason='CHECK_SOURCE_THEN_RESUME';
   else if(r.next==='resume')go('resume');
   else go('status');
 }else stopReason='CHECK_USER_INTENT';
 const reusable=id&&['status','report','clusters','evidence'].includes(stage);
 const snapshotId=reusable?hash([tool,id,stage,r]):undefined;
 const unchanged=!!snapshotId&&snapshotId===input.ifSnapshotId;
 const body=unchanged?{unchanged:true,workloadId:id,partial:r.partial,states:r.states,more:r.more}:r;
 return {...body,snapshotId,buildId,contractVersion,stage,revision:r.revision??null,
  progress:{total:r.total??r.coverage?.total??null,remaining:r.outstanding??r.remainingCount??r.missing?.length??null},
  evidenceCoverage:r.evidenceCoverage??r.stats?.verification??r.coverage??null,warnings:r.warnings??[],terminal,stopReason,next};
}
