import test from 'node:test';
import assert from 'node:assert/strict';
import {makeHspPlan} from './src/hsp-actions.mjs';
import {runHspCase,checkPlan} from './edge-extension/hspCase.mjs';

const input={
  action:'fill_close',caseNumber:'0001',tenantId:'sample',recordId:'c_sample_01',
  triage:{is_attack:'Indeterminate',success_status:'Chưa xác định',attack_type:'Authentication',
    impact_now:'Cần thêm thông tin xác minh',future_risk:'Truy cập trái phép',
    when:'21/12/2026 09:21',what:'Đăng nhập thất bại rồi thành công',where:'Windows Security',
    who:'Tài khoản test trên máy test',how:'Chuỗi xác thực',protection_status:'Chưa rõ',
    further_investigate:'Đối chiếu log gốc'},
  recommendation:'Xác nhận với người dùng',next_step:'Kiểm tra log',
  findings:[{alertId:'a1',evidence:'Chuỗi xác thực',raw:{tenantId:'sample',reference:'r1',platform:'Windows',
    eventIndex:0,events:[{event:{code:'4624'},host:{name:'test'}}]}}],final_finding:'Cần thêm thông tin xác minh'
};
const evidence={alerts:{total:1,rows:[{alert_id:'a1',sourceRef:'r1',tenant_id:'sample',case_id:input.recordId,title:'Login',timestamp:'2026-12-21T02:21:00Z'}]}};
const job=makeHspPlan(input,evidence);
const fixture=()=>({
  record:{id:input.recordId,tenant_id:'sample',assignee:'your.email@example.com',status:'Open',severity:'H'},
  title:'Sample',alerts:{rows:[{alert_id:'a1'}],total:1},description:'Old SOP',
  tasks:job.forms.map(f=>({id:f.id,title:f.id,status:f.step<=2?'DONE':'TODO',
    formSchema:Object.keys(f.data).map(key=>({key})),formData:{}}))
});
test('HSP Description follows Mode B independently of SLA task values',()=>{
  assert.match(job.description,/^_Case General INFO_/);
  assert.ok(job.description.includes('_Case Detail INFO_(4W1H)'));
  assert.ok(job.description.includes('HSP Alert a1'));
  assert.ok(job.description.includes('event.code=4624'));
  assert.throws(()=>makeHspPlan({...input,findings:[{alertId:'a1',evidence:'Login'}]},evidence),/RAW_EVIDENCE_REQUIRED/);
  assert.match(job.description,/Priority\):\*\* Medium/);
  assert.equal(job.forms[0].data.priority,'MEDIUM');
  assert.equal(job.forms[3].data.close_status,'Indeterminate');
  const changed=fixture();
  changed.alerts.total=2;
  assert.throws(()=>checkPlan(job,changed),/COVERAGE/);
});
test('HSP preview, verified fill then close, stale Description stops Resolve',async t=>{
  const before=globalThis.chrome;
  t.after(()=>{globalThis.chrome=before});
  let snapshot=fixture(),writes=[],fail=false;
  const tab={id:12,active:false,status:'complete'};
  globalThis.chrome={
    tabs:{query:async()=>[{windowId:3}],create:async opts=>Object.assign(tab,opts),
      get:async()=>tab,remove:async()=>{}},
    scripting:{executeScript:async({func,args:[args]})=>{
      if(func.name==='surveyCases')return [{result:structuredClone(snapshot)}];
      writes.push(args.step);
      if(args.step==='form'){
        snapshot.tasks.find(t=>t.id===args.form.id).formData=args.form.data;
        snapshot.description='Generated SOP';
      }
      if(args.step==='severity')snapshot.record.severity='M';
      if(args.step==='description'){
        assert.equal(args.previous,'Generated SOP');
        if(fail)return [{result:{error:'HSP_DESCRIPTION_CHANGED'}}];
        snapshot.description=args.job.description;
      }
      if(args.step==='resolve')snapshot.record.status='Resolved';
      return [{result:{ok:true}}];
    }}
  };
  const run=action=>runHspCase({...job,action,expiresAt:Date.now()+60000});
  assert.equal((await run('preview')).descriptionDraft,job.description);
  assert.deepEqual(writes,[]);
  assert.equal((await run('fill_close')).verified,true);
  assert.deepEqual(writes,['form','form','form','form','severity','description','resolve']);
  snapshot.record.status='Open';
  snapshot.description='Generated SOP';
  writes=[];
  fail=true;
  assert.equal((await run('fill_close')).verified,false);
  assert.deepEqual(writes,['description']);
});
test('F10 six alerts, ten tasks, two completed, stale priority and unverified caller raw',async()=>{
 const {runHspAction}=await import('./src/hsp-actions.mjs');
 const s=fixture();
 s.record.title='Fixture';
 s.record.severity='Medium';
 s.tasks[0].formData.priority='Critical';
 while(s.tasks.length<10)s.tasks.push({id:'other'+s.tasks.length,title:'Other',status:'TODO'});
 s.alerts={total:6,rows:Array.from({length:6},(_,i)=>({...evidence.alerts.rows[0],alert_id:'a'+(i+1),sourceRef:'r'+(i+1)}))};
 const findings=s.alerts.rows.map(({alert_id})=>({alertId:alert_id,evidence:'Fixture alert'}));
 const a={...input,action:'preview',responseProfile:'guided',previewSnapshot:{...s,caseNumber:input.caseNumber},findings,final_finding:undefined};
 const full=await runHspAction(a);
 assert.equal(full.tasks.filter(t=>t.status==='DONE').length,2);
 assert.equal(full.forms.length,2);
 assert.equal(full.forms[0].data.priority,'MEDIUM');
 assert.equal(full.tasks[0].formData.priority,'Critical');
 assert.equal(full.warnings.length,6);
 assert.equal((full.descriptionDraft.match(/HSP Alert a/g)||[]).length,6);
 assert.equal(full.source,'backlog_snapshot');
 const compact=await runHspAction({...a,snapshotId:full.snapshotId});
 assert.equal(compact.tasks,undefined);
 assert.deepEqual(compact.forms,full.forms);
 assert.equal(compact.descriptionDraft,full.descriptionDraft);
 s.tasks[0].formData.priority='Medium';
 const changed=await runHspAction({...a,snapshotId:full.snapshotId});
 assert.deepEqual(changed.changedIds,['task/sop_triage/formData/priority']);
 assert.equal(changed.descriptionDraft,undefined);
});
