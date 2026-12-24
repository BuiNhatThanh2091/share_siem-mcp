import test from 'node:test';
import assert from 'node:assert/strict';
import {inspect,markVariants} from './src/verification.mjs';
import {delta} from './src/delta.mjs';
import {makeWorkflow} from './src/workflow.mjs';
import {guided} from './src/guided.mjs';
import {snapshotVersion,runHspAction} from './src/hsp-actions.mjs';
import {traceWithHandles,resolveProof} from './src/proof.mjs';
import {acquire} from './src/lock.mjs';
import {mkdtempSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {execFileSync} from 'node:child_process';
import {read,save,atomic} from './src/journal.mjs';
import {siemModeA} from './src/siem-mode-a.mjs';

process.env.SIEM_TEST_JOURNAL=mkdtempSync(join(tmpdir(),'soc-replay-'));
process.env.SIEM_ACCOUNT_SCOPE='fixture';
process.env.SIEM_CASE_TTL_SECONDS='300';
const rows=(n,f)=>Array.from({length:n},(_,i)=>f(i));
const snapshot=n=>({caseRecord:{caseId:'1',routeId:'route',status:'Open',owner:'fixture',customer:'fixture',tags:[],description:''},
 inventory:{totalAlerts:n,inventoryComplete:true,alerts:rows(n,i=>({alertId:String(i)}))}});
const input={customer:'fixture',caseId:1};
test('F01 all case References including zero',async()=>{
 for(let i=0;i<100;i++){
   const snap=snapshot(i%7);
   const flow=makeWorkflow({inspect:async()=>snap});
   const result=await flow({...input,step:'begin'});
   assert.deepEqual(result.required,snap.inventory.alerts.map(a=>a.alertId));
   assert.equal(result.coverage.total,i%7);
   if(!result.required.length)assert.equal((await flow({...input,step:'preview',investigationId:result.investigationId})).state,'NEED_EVIDENCE');
 }
});
test('F02–05 outliers, controls, ties, ordering, schema gaps and full event set',()=>{
 for(const pos of [0,49,50,98]){
  const items=rows(100,id=>({id,verification:inspect(id,[{outcome:'fail'},id===pos?{outcome:'success'}:id===pos+1?{outcome:'fail','host.name':'new','process.name':'child'}:{outcome:'fail','host.name':'normal','process.name':'main'}],'fixture')}));
  // Same observed host/process on the successful login.
  items[pos].verification=inspect(pos,[{outcome:'fail'},{outcome:'success','host.name':'normal','process.name':'main'}],'fixture');
  markVariants(items,()=>1);
  assert.deepEqual(items.filter(i=>i.verification.outlier).map(i=>i.id),[pos,pos+1]);
 }
 for(const field of ['source.ip','LogonType','url.original','future']){
   for(const count of [0,1,50]){
     const items=rows(100,id=>({id,verification:inspect(id,[{[field]:id<count?'a':'b'}],'fixture',false,null,[field])}));
     markVariants(items,()=>1);
     assert.equal(items.filter(i=>i.verification.outlier).length,count===1?1:0);
     assert.equal(new Set(items.map(i=>i.verification.chainId)).size,count?2:1);
   }
 }
 const events=rows(1000,i=>({action:i===998?'success':i===999?'grant':'fail'}));
 assert.deepEqual(inspect(1,events,'x').rareEvents.map(e=>e.index),[998,999]);
 assert.ok(inspect(1,events.slice(0,900),'x',true).partial);
 const items=rows(20,id=>({verification:inspect(id,[{action:'login'}],'fixture',false,null,['source.ip'])}));
 markVariants(items,()=>1);
 assert.ok(items.every(i=>i.verification.comparisonGap.includes('source.ip')));
});
test('F06 late evidence invalidates dependent chain; deletion excluded from current total',()=>{
 const before=rows(100,i=>({id:String(i),version:'a',verification:{linked:true,chainId:String(i>>1),ref:'old'}}));
 const after=structuredClone(before);
 after.pop();
 after[0].verification.ref='new';
 after.push({id:'100'},{id:'101'});
 assert.deepEqual(delta(before,after),{total:101,added:['100','101'],changed:['0'],affected:['1','98'],removed:['99'],unknown:[]});
 assert.throws(()=>delta(before,[...after,after[0]]),/INVALID/);
});
test('F07 tenant-specific proof is re-read, not caller raw',async()=>{
 process.env.SIEM_HSP_SOURCES=JSON.stringify({demo:{platform:'crowdstrike',customer:'a',cid:'cidA'}});
 const a={platform:'crowdstrike',customer:'a',id:'ref',hspTenant:'demo'};
 let cid='cidA';
 const trace=async()=>({result:{id:'ref',platform:a.platform,cid,events:[{action:'test'}]}});
 const proof=await traceWithHandles(a,trace);
 const request={tenantId:'demo',action:'fill',findings:[{alertId:'item',proof:{eventId:proof.eventIds[0],evidenceId:proof.evidenceId}}]};
 const s={alerts:{rows:[{alert_id:'item',sourceRef:'ref'}]}};
 assert.equal((await resolveProof(request,s,trace)).findings[0].raw.events[0].action,'test');
 cid='cidB';
 await assert.rejects(resolveProof(request,s,trace),/UNVERIFIED/);
 await assert.rejects(traceWithHandles({...a,hspTenant:'other'},trace),/MAPPING/);
});
test('F08 UNCERTAIN is blocked; missing with no worker never polls indefinitely',()=>{
 for(const value of [{nextAction:'VERIFY_SUBMISSION'},{states:{missing:1},next:'status'}]){
   const r=guided('xsiam_mode_a',{step:'status',workloadId:'x'},value);
   assert.equal(r.next,null);assert.ok(r.stopReason);assert.equal(r.terminal,false);
 }
});
test('F09 encrypted restart at 67, isolation, stale CAS, no duplicate reads',async()=>{
 const id='fixture',key=['siem-mode-a',id];
 const items=rows(100,n=>({id:String(n),state:n<67?'recorded':'pending',report:n<67?{verdict:'FP'}:null}));
 atomic(()=>save(key,{id,items,platform:'qradar',complete:true,total:100,warnings:[],autoTrace:false}));
 const stale=read(key);
 const code="import {read,save} from './src/journal.mjs';const k=['siem-mode-a','fixture'],w=read(k);let n=0;for(const i of w.items)if(i.state==='pending'){i.state='recorded';i.report={verdict:'TP'};n++}save(k,w);console.log(n)";
 const restart=()=>execFileSync(process.execPath,['--input-type=module','-e',code],{encoding:'utf8',windowsHide:true}).trim();
 assert.equal(restart(),'33');assert.equal(restart(),'0');
 assert.throws(()=>save(key,stale),/STALE_REVISION/);
 assert.deepEqual((await siemModeA({step:'report',workloadId:id})).verdicts,{FP:67,TP:33});
 process.env.SIEM_ACCOUNT_SCOPE='other';assert.equal(read(key),null);
 process.env.SIEM_ACCOUNT_SCOPE='fixture';
 const release=await acquire('fixture');
 try{await assert.rejects(acquire('fixture'),/BUSY/)}finally{release()}
});
test('F10 changed form, sourceRef, 501 partial',async()=>{
 const s={record:{id:'c_demo_1',tenant_id:'demo',assignee:'your.email@example.com',status:'Open',title:'fixture'},tasks:[{id:'task',formData:{priority:'Critical'}}],alerts:{total:501,rows:rows(500,i=>({alert_id:String(i),sourceRef:String(i)}))}};
 const a={caseNumber:'1',tenantId:'demo',recordId:'c_demo_1',action:'preview',previewSnapshot:{...s,caseNumber:'1'}};
 const first=await runHspAction(a);
 assert.deepEqual(first.warnings,['ALERTS_PARTIAL']);
 s.tasks[0].formData.priority='Medium';s.alerts.rows[0].sourceRef='changed';
 const result=snapshotVersion({...a,snapshotId:first.snapshotId},s);
 assert.deepEqual(result.changedIds,['task/task/formData/priority','alert/0/sourceRef']);
});
test('F11 durable case resume and skipTrace mismatch',async()=>{
 const snap=snapshot(2);
 const make=()=>makeWorkflow({persist:true,inspect:async()=>snap,read:async()=>({platform:'qradar',id:'0',source:'fixture',events:[{action:'x'}]})});
 const flow=make(),{investigationId}=await flow({...input,step:'begin'});
 const a={...input,investigationId};
 await flow({...a,step:'trace',reference:'0'});
 const resumed=await make()({...a,step:'resume'});
 assert.deepEqual(resumed.completed,['0']);assert.deepEqual(resumed.missing,['1']);
 await assert.rejects(make()({...a,step:'preview',skipTrace:true}),/SKIP_TRACE/);
 snap.inventory.alerts[0].sourceRef='changed';
 await assert.rejects(make()({...a,step:'resume'}),/CASE_CHANGED/);
});
test('F13 inventory only with explicit IDs',async()=>{
 const state=await siemModeA({step:'begin',platform:'qradar',ids:['1','2'],autoTrace:false});
 assert.equal(state.autoTrace,false);
 assert.equal(state.states.pending,2);
 assert.equal(state.evidenceComplete,false);
});
test('F11 requires explicit event for multiple rows, rejects duplicate inventory and single-step waiver',async()=>{
 const snap=snapshot(1);
 const flow=makeWorkflow({inspect:async()=>snap,read:async()=>({platform:'qradar',id:'0',source:'fixture',events:[{action:'x'},{action:'y'}]})});
 const {investigationId}=await flow({...input,step:'begin'});
 const req={...input,investigationId};
 await flow({...req,step:'trace',reference:'0'});
 await assert.rejects(flow({...req,step:'preview',analysis:{}}),/EVENT_INDEX_REQUIRED/);
 snap.inventory.alerts.push({alertId:'0'});
 await assert.rejects(flow({...input,step:'begin'}),/REFERENCE_SET/);
});
test('Guided pagination never starts a second workload, changing a single row invalidates warm response',()=>{
 const a={step:'begin',responseProfile:'guided'};
 const r=guided('xsiam_mode_a',a,{more:true,workloadId:'w',nextAction:'POLL'});
 assert.equal(r.next.arguments.step,'poll');
 const query={...a,step:'report',workloadId:'w'};
 const data={rows:[{id:'a',state:'recorded'}],partial:true};
 const first=guided('siem_mode_a',query,data);
 const next={...query,ifSnapshotId:first.snapshotId};
 assert.ok(guided('siem_mode_a',next,data).unchanged);
 data.rows[0].state='review';
 assert.equal(guided('siem_mode_a',next,data).rows[0].state,'review');
});
test('bounded retries apply to reads only',async()=>{
 const {guidedFailure}=await import('./src/guided.mjs');
 const check=step=>guidedFailure('siem_mode_a',{workloadId:'w',step},'SIEM_TIMEOUT');
 assert.equal(check('record').next,null);
 assert.equal(check('status').next.retryAfterMs,500);
 assert.equal(check('status').next.retryAfterMs,1000);
 assert.equal(check('status').next,null);
});
test('profile requires RDP type and distinguishes query-only and new fields',async()=>{
 const {requirements}=await import('./src/profiles.mjs');
 const required=requirements({behaviorProfile:'rdp'});
 const v=inspect(1,[{'user.name':'x','host.name':'h','source.ip':'192.0.2.1','event.outcome':'success'}],'x',false,null,required);
 assert.deepEqual(v.requiredGap,['winlog.event_data.LogonType']);
});
test('guided record saves valid siblings and reports rejected IDs without consuming them',async()=>{
 const id='batch-fixture',key=['siem-mode-a',id];
 const items=['a','b'].map(id=>({id,state:'review',count:1}));
 save(key,{id,items,platform:'qradar',tenant:'demo',complete:true,total:2,warnings:[],autoTrace:true});
 const findings=items.map(({id})=>({id,verdict:'Indeterminate',gap:id==='a'?'unknown':undefined,evidence:'fixture'}));
 const result=await siemModeA({step:'record',workloadId:id,responseProfile:'guided',findings});
 assert.deepEqual(result.rejected,[{id:'b',code:'GAP_REQUIRED'}]);
 assert.deepEqual(read(key).items.map(i=>i.state),['recorded','review']);
 assert.equal(result.partial,true);
});
