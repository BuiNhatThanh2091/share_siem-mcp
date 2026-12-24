import {resolveProof} from './proof.mjs';
import {hash,read,save,atomic} from './journal.mjs';
import {z} from 'zod';
import {extensionCommand} from './extension-bridge.mjs';
import {render,evidenceRow} from './workflow.mjs';
import {checkPlan} from '../edge-extension/hspCase.mjs';

const text=z.string().trim().min(1).max(12000);
const triage=z.object({
  is_attack:z.enum(['True Positive','False Positive','Indeterminate']),
  success_status:z.enum(['Thành công','Thất bại','Chưa xác định']),
  attack_type:text,impact_now:text,future_risk:text,
  when:text,what:text,where:text,who:text,how:text,protection_status:text,
  further_investigate:text
}).strict();

export const hspActionSchema={
  browserSource:z.literal('edge_extension'),
  action:z.enum(['preview','fill','severity','fill_close']),
  tenantId:z.string().regex(/^[\w-]+$/),
  caseNumber:z.string().regex(/^\d+$/).describe('Visible case number, retain leading zeros'),
  recordId:z.string().regex(/^c_[\w-]+$/),
  triage:triage.optional(),
  recommendation:text.optional(),next_step:text.optional(),
  snapshotId:text.optional(),
  previewSnapshot:z.object({caseNumber:text,record:z.object({id:text,tenant_id:text,title:text,status:text,assignee:text,severity:text}),
    tasks:z.array(z.object({id:text,title:text,status:text,formData:z.unknown().optional(),formSchema:z.array(z.object({key:text,options:z.array(text).optional()})).optional()})),
    alerts:z.object({total:z.number().int(),rows:z.array(z.object({alert_id:text,tenant_id:text,case_id:text,title:text,
      timestamp:text,sourceRef:text.optional(),description:z.string().optional()}))})}).optional()
    .describe('Preview only. Optional snapshot from soc_hsp_backlog cases_api and case_alerts. Never used for writes.'),
  findings:z.array(z.object({alertId:text,evidence:text,
    proof:z.object({evidenceId:text,eventId:text,minutes:z.number().int().positive().max(1440).optional(),limit:z.number().int().positive().max(100).optional()}).optional(),raw:z.object({tenantId:text,reference:text,
    platform:text,eventIndex:z.number().int().nonnegative(),events:z.array(z.record(z.string(),z.unknown())).min(1)}).optional()}).strict()).min(1).optional()
    .describe('Cover every linked HSP alert with concrete evidence and eventIndex if available.'),
  final_finding:text.optional()
};

function detailEvidence(findings,snapshot,input){
  const rows=snapshot.alerts.rows;
  if(rows.length!==snapshot.alerts.total||rows.length!==findings.length)throw Error('HSP_ALERT_COVERAGE_CHANGED');
  const records=[];
  const missing=[];
  for(const row of [...rows].sort((a,b)=>a.timestamp.localeCompare(b.timestamp))){
    const f=findings.find(item=>item.alertId===row.alert_id);
    if(!f||row.tenant_id!==input.tenantId||row.case_id!==input.recordId)throw Error('HSP_ALERT_SCOPE_MISMATCH');
    const time=new Intl.DateTimeFormat('vi-VN',{dateStyle:'short',timeStyle:'medium',timeZone:'Asia/Ho_Chi_Minh'}).format(new Date(row.timestamp));
    const cmd=row.description?.match(/Process Commandline:[ \t]*([^\r\n]+)/i)?.[1]?.trim();
    const detail=[time,row.title,cmd&&cmd!=='-'?'Command '+cmd:'',f.evidence].filter(Boolean).join(' | ');
    records.push({platform:'HSP Alert',id:row.alert_id,excerpt:detail.replace(/\s+/g,' ')});
    if(!f.raw){missing.push(row.alert_id);continue;}
    const raw=f.raw;
    if(!row.sourceRef||raw.reference!==row.sourceRef||raw.tenantId!==input.tenantId)throw Error('HSP_RAW_REFERENCE_MISMATCH');
    records.push(evidenceRow({platform:'Raw log '+raw.platform,id:raw.reference+' eventIndex='+raw.eventIndex,events:raw.events},raw.eventIndex));
  }
  if(missing.length){
    if(input.action!=='preview')throw Error('HSP_RAW_EVIDENCE_REQUIRED');
    records.push({platform:'Raw log',id:input.tenantId,excerpt:'Cần thêm thông tin xác minh. Thiếu log gốc cho '+(missing.length===rows.length?'toàn bộ '+rows.length+' alert':missing.join(', '))+'.'});
  }
  return records;
}

export function makeHspPlan(input,snapshot){
  const {action,tenantId,caseNumber,recordId,findings,triage,recommendation,next_step,final_finding}=input;
  if(!recordId.startsWith('c_'+tenantId+'_'))throw Error('HSP_CASE_TENANT_MISMATCH');
  const plan={operation:'hsp_case',action,tenantId,caseNumber,recordId,forms:[]};
  if(action==='severity')return plan;
  if(action==='preview'&&!triage)return plan;
  if(!triage||!recommendation||!next_step||!findings?.length)throw Error('HSP_ANALYSIS_REQUIRED');
  plan.alertIds=findings.map(f=>f.alertId);
  if(new Set(plan.alertIds).size!==findings.length)throw Error('HSP_DUPLICATE_ALERT');
  const records=detailEvidence(findings,snapshot,input);
  records.push({platform:'HSP',id:caseNumber,excerpt:triage.further_investigate.replace(/\s+/g,' ')});
  plan.description=render({
    priority:'Medium',verdict:triage.is_attack==='Indeterminate'?'Cần thêm thông tin xác minh':triage.is_attack,
    attack:triage.attack_type,outcome:triage.success_status,impact:triage.impact_now,
    risk:triage.future_risk,next:next_step,recommendation,when:triage.when,what:triage.what,
    protection:triage.protection_status,where:triage.where,who:triage.who
  },records);
  plan.forms.push({id:'sop_triage',step:1,data:{...triage,priority:'MEDIUM'}},
    {id:'sop_resolution',step:2,data:{recommendation,next_step}});
  if(action==='fill_close'&&!final_finding)throw Error('HSP_CONCLUSION_REQUIRED');
  if(final_finding&&action!=='fill'){
    const close_status={'True Positive':'True positive','False Positive':'False positive','Indeterminate':'Indeterminate'}[triage.is_attack];
    plan.forms.push({id:'conclusion',step:8,data:{final_finding}},
      {id:'close_case',step:10,data:{close_status}});
  }
  return plan;
}

const versions=new Map();
export function snapshotVersion(input,s){
 const scope=hash([input.tenantId,input.recordId,input.caseNumber,!!input.previewSnapshot,process.env.SIEM_ACCOUNT_SCOPE]);
 const fields=new Map();
 for(const [prefix,rows] of [['case',[s.record]],['task',s.tasks],['alert',s.alerts.rows]]){
   for(const row of rows)for(const [key,v] of Object.entries(row)){
     const id=prefix+'/'+(row.alert_id??row.id??row.case_id)+'/'+key;
     if(key==='formData'&&v&&typeof v==='object'){
       for(const [k,x] of Object.entries(v))fields.set(id+'/'+k,hash(x));
     }else fields.set(id,hash(v));
   }
 }
 fields.set('description',hash(s.description??null));
 fields.set('total',hash(s.alerts.total));
 const snapshotId=hash([scope,[...fields].sort()]);
 const prior=versions.get(input.snapshotId);
 if(input.snapshotId&&(!prior||prior.scope!==scope))throw Error('HSP_SNAPSHOT_EXPIRED');
 const changedIds=prior?[...new Set([...prior.fields.keys(),...fields.keys()])].filter(k=>fields.get(k)!==prior.fields.get(k)):[];
 versions.set(snapshotId,{fields,scope});
 if(versions.size>64)versions.delete(versions.keys().next().value);
 return {snapshotId,changedIds};
}
export async function runHspAction(input){
  const send=plan=>extensionCommand({...plan,expiresAt:Date.now()+90000});
  if(input.previewSnapshot&&input.action!=='preview')throw Error('HSP_SNAPSHOT_PREVIEW_ONLY');
  const key=['hsp-write',input.tenantId,input.recordId];
  async function commit(plan){
    atomic(()=>{
      if(read(key)?.pending)throw Error('HSP_RECONCILE_REQUIRED');
      save(key,{pending:true,action:plan.action,at:Date.now()});
    });
    const result=await send(plan);
    save(key,{pending:!result.verified,completed:result.completed,stage:result.stage,at:Date.now()});
    return result;
  }
  if(input.action==='severity')return commit(makeHspPlan(input));
  const snapshot=input.previewSnapshot??await send(makeHspPlan({...input,action:'preview',triage:undefined}));
  if(snapshot.error)throw Error(snapshot.error);
  if(input.previewSnapshot&&snapshot.caseNumber!==input.caseNumber)throw Error('HSP_CASE_NUMBER_MISMATCH');
  checkPlan(makeHspPlan({...input,action:'preview',triage:undefined}),{...snapshot,title:snapshot.record.title});
  if(!snapshot.alerts?.rows||!Array.isArray(snapshot.tasks))throw Error('HSP_SNAPSHOT_INCOMPLETE');
  const version=snapshotVersion(input,snapshot);
  const coverage={total:snapshot.alerts.total,read:snapshot.alerts.rows.length};
  if(coverage.read!==coverage.total||new Set(snapshot.alerts.rows.map(r=>r.alert_id)).size!==coverage.total||version.changedIds.length){
    if(input.action!=='preview')throw Error('HSP_REVIEW_REQUIRED');
    return {...version,coverage,preview:true,source:input.previewSnapshot?'backlog_snapshot':'live',warnings:[version.changedIds.length?'SNAPSHOT_CHANGED':'ALERTS_PARTIAL']};
  }
  if(input.action!=='preview'&&!input.snapshotId)throw Error('HSP_SNAPSHOT_REQUIRED');
  if(input.findings)input=await resolveProof(input,snapshot);
  const plan=makeHspPlan(input,snapshot);
  const forms=checkPlan(plan,{...snapshot,title:snapshot.record.title});
  if(input.action==='preview')return {...(input.snapshotId&&input.responseProfile==='guided'?{}:snapshot),...version,coverage,warnings:input.findings?.filter(f=>!f.proof).map(f=>'UNVERIFIED_RAW '+f.alertId)??[],preview:true,source:input.previewSnapshot?'backlog_snapshot':'live',forms,descriptionDraft:plan.description};
  return commit({...plan,expected:{tasks:snapshot.tasks,alerts:snapshot.alerts,record:snapshot.record}});
}
