import {randomUUID} from 'node:crypto';
import {inspect,markVariants} from './verification.mjs';

const causeOf=row=>row.actor_process_causality_id??row.causality_id??row.causality;
const iso=t=>new Date(t).toISOString();
function schedule(w,item,v,rows){
 if(!v.signals.length)return;
 const prior=w.jobs.findLast(j=>j.deepFor===item.issueId);
 if(prior){
   v.deepJobId=prior.id;
   v.deep=prior.deepResult??prior.state;
   return;
 }
 const causes=new Set([item.causality,...rows.map(causeOf)].filter(Boolean));
 // Never interpolate an untrusted log string into XQL.
 if(causes.size!==1||!Number.isFinite(item.time)){v.deep='missing-pivot';return}
 const [cause]=causes;
 if(typeof cause!=='string'||!/^[a-zA-Z0-9_+./:=-]+$/.test(cause)){v.deep='invalid-pivot';return}
 const pad=(w.groupMinutes??15)*60000;
 const job={id:randomUUID(),kind:'XQL',ids:[item.issueId],deepFor:item.issueId,cause,state:'QUEUED',
   timeRange:iso(item.time-pad)+' to '+iso(item.time+pad),
   query:'dataset = xdr_data | filter actor_process_causality_id = "'+cause+'" | fields _time, agent_hostname, actor_process_causality_id, event_type, actor_process_image_name, action_process_image_name, action_process_image_command_line, action_remote_ip, action_file_path'};
 w.jobs.push(job);
 v.deepJobId=job.id;
 v.deep='QUEUED';
}

export function checkRawRisk(w,item,alert){
 if(String(alert?.alert_id)!==item.issueId)return;
 const {signals}=inspect(item.issueId,[alert],w.id);
 if(!signals.length)return;
 item.verification??={linked:false,signals:[]};
 const v=item.verification;
 v.signals=[...new Set([...v.signals,...signals])];
 schedule(w,item,v,[alert]);
}

export function verifyXql(w,job,result,loadRaw){
 const ids=new Set(job.ids);
 const members=new Map(w.items.filter(i=>ids.has(i.issueId)).map(i=>[i.issueId,i]));
 const unique=new Map();
 for(const i of w.items){
   if(i.causality)unique.set(i.causality,unique.has(i.causality)?null:i.issueId);
 }
 const mapped=new Map();
 for(const [n,row] of (result.rows??[]).entries()){
   if(!row||typeof row!=='object')continue;
   const cause=causeOf(row),direct=row.issue_id??row.issueId??row.alert_id;
   const id=direct!=null?String(direct):unique.get(cause);
   const item=members.get(id);
   if(!item)continue;
   if(cause&&item.causality&&cause!==item.causality)continue;
   const host=row.agent_hostname??row.host_name??row.host;
   if(host&&item.host&&String(host).toLowerCase()!==String(item.host).toLowerCase())continue;
   if(!mapped.has(id))mapped.set(id,[]);
   mapped.get(id).push(n);
 }
 job.matchedIds=[];
 if(job.deepFor){
   const item=members.get(job.deepFor);
   const hit=result.rows?.some(r=>r&&causeOf(r)===job.cause&&
     (!r.agent_hostname||!item.host||String(r.agent_hostname).toLowerCase()===String(item.host).toLowerCase()));
   job.deepResult=!hit?'empty':result.truncated?'partial':'complete';
   if(item.verification)item.verification.deep=job.deepResult;
   return;
 }
 for(const [id,indices] of mapped){
   const item=members.get(id);
   const rows=indices.map(n=>result.rows[n]);
   const v=inspect(id,rows,[w.id,job.id],!!result.truncated,undefined,w.requiredFields);
   if(!v.linked)continue;
   job.matchedIds.push(id);
   const raw=item.rawChecked?null:loadRaw(item);
   const fromRaw=raw&&String(raw.alert_id)===id?inspect(id,[raw],w.id).signals:[];
   v.signals=[...new Set([...v.signals,...fromRaw,...(item.verification?.signals??[])])];
   v.jobId=job.id;
   v.rowIndex=indices[0];
   v.matches=indices.length;
   if(!item.verification?.linked||!v.partial||item.verification.partial)item.verification=v;
   else item.verification.signals=v.signals;
   schedule(w,item,item.verification,rows);
 }
 for(const i of w.items){
   if(i.host&&i.verification?.linked&&i.verification.parts)i.verification.parts.inventoryHost=String(i.host).toLowerCase();
 }
 markVariants(w.items,i=>JSON.stringify([i.product,i.rule||i.name||i.issueId]));
 for(const item of w.items){
   if(item.reused&&(item.verification?.outlier||item.verification?.comparisonGap)){
     item.reused=false;
     item.report=null;
     item.verification={linked:false,signals:[],outlier:true};
     w.clusters.push([item.issueId]);
   }
 }
}

export function validXqlRow(w,item,job,result,index){
 if(!job||job.id!==item.verification?.jobId||result?.state!=='STATUS_040_OK')return false;
 const row=result.rows?.[index];
 if(!row)return false;
 const direct=row.issue_id??row.issueId??row.alert_id,cause=causeOf(row);
 const host=row.agent_hostname??row.host_name??row.host;
 if(host&&item.host&&String(host).toLowerCase()!==String(item.host).toLowerCase())return false;
 if(cause&&item.causality&&cause!==item.causality)return false;
 return direct!=null?String(direct)===item.issueId:!!cause&&cause===item.causality&&
   w.items.filter(i=>i.causality===cause).length===1;
}
