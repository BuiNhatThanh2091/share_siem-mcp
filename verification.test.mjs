import test from 'node:test';
import assert from 'node:assert/strict';
import {inspect,coverage,validateFinding} from './src/verification.mjs';
import {verifySiem,linkedRecords} from './src/verify-siem.mjs';
import {verifyXql,validXqlRow} from './src/verify-xsiam.mjs';

const time=Date.parse('2026-12-20T00:00:00Z');
const finding={verdict:'FP',evidence:'known TeamCity job',behavior:'inventory',impact:'none seen',protection:'N/A',
  priority:'Low',outcome:'executed',observed:'podman info'};
const risk='powershell.exe -EncodedCommand DEMO';
const storeFor=data=>({read:key=>data.get(key.at(-1)),save:()=>{}});
test('ELK 99 equal originals and one suspicious child. Only that child triggers a deeper lookup',async()=>{
 const items=Array.from({length:100},(_,n)=>({id:String(n),rule:'java',original:true,state:'review',parent:{id:'e'+n}}));
 const data=new Map(items.map(({id})=>[id,{index:'logs-endpoint',original:{_id:'e'+id,_source:{
  '@timestamp':new Date(time).toISOString(),process:{entity_id:'p'+id,command_line:'podman info'}}}}]));
 const child={_id:'child',_source:{process:{parent:{entity_id:'p87'},command_line:risk}}};
 let queries=0;
 await verifySiem({id:'w',platform:'elastic',items,minutes:10,eventLimit:20},items,fn=>fn(async(path,{data:{params:{body}}})=>{
   queries++;
   if(body.aggs)return {hits:{hits:[]},aggregations:{links:{buckets:items.map(({id})=>({
     doc_count:id==='87'?1:0,examples:{hits:{hits:id==='87'?[child]:[]}}
   }))}}};
   assert.match(JSON.stringify(body.query),/p87/);
   return {hits:{total:1,hits:[child]}};
 }),storeFor(data));
 assert.equal(queries,2);
 assert.deepEqual(coverage(items),{linked:100,outliers:1,danger:1,deepComplete:1,deepOpen:0});
 const v=items[0].verification;
 validateFinding({...finding,evidenceRef:v.ref},v,'0',[data.get('0').original]);
 assert.throws(()=>validateFinding({...finding,evidenceRef:v.ref},items[87].verification,'87'),/ID_EVIDENCE_REQUIRED/);
 assert.throws(()=>validateFinding({...finding,evidenceRef:v.ref,observed:'different'},v,'0',[data.get('0').original]),/OBSERVATION_NOT_FOUND/);
});
test('QRadar checks Offense ownership. A rare benign event does not trigger deep trace',async()=>{
 const items=['1','2','3','4','5','6'].map(id=>({id,rule:'rule',state:'review'}));
 const data=new Map(items.map(({id})=>[id,{offense:{id:id==='6'?7:Number(id)},events:[{'Event Name':id==='5'?'Ransomware':id==='4'?'unusual login':'login'}]}]));
 const calls=[];
 await verifySiem({id:'w',platform:'qradar',items},items,null,storeFor(data),async(w,i)=>{
   calls.push(i.row.id);throw Error('timeout');
 });
 assert.deepEqual(calls,['5']);
 assert.ok(items[3].verification.outlier);
 assert.equal(items[5].verification.linked,false);
 const v=items[4].verification;
 assert.throws(()=>validateFinding({...finding,observed:'Ransomware',justification:'checked',evidenceRef:v.ref},v,'5',data.get('5').events),/DANGER_TRACE_INCOMPLETE/);
 assert.throws(()=>validateFinding({verdict:'Indeterminate'},v,'5'),/GAP_REQUIRED/);
 validateFinding({verdict:'Indeterminate',gap:'AQL failed'},v,'5');
});
test('XSIAM: fail closed for host-only, ambiguous cause and missing rows. One deep job per risky ID',()=>{
 const w={id:'w',jobs:[],items:['1','2','3','4'].map(issueId=>({issueId,time,host:'worker',causality:issueId==='4'?'c4':'shared'}))};
 const job={id:'q',ids:['1','2','3','4']};
 const result={state:'STATUS_040_OK',rows:[{agent_hostname:'worker',event_type:'process'},{causality_id:'shared',event_type:'process'},
   {issue_id:'1',event_type:'process'},{issue_id:'4',action_process_image_command_line:risk}]};
 for(let i=0;i<2;i++)verifyXql(w,job,result,()=>null);
 assert.deepEqual(job.matchedIds,['1','4']);
 assert.equal(w.jobs.length,1);
 assert.equal(w.jobs[0].deepFor,'4');
 assert.ok(!validXqlRow(w,w.items[0],job,result,3));
 assert.ok(validXqlRow(w,w.items[0],job,result,2));
 verifyXql(w,w.jobs[0],{rows:[{actor_process_causality_id:'c4',event_type:'network'}]},()=>null);
 assert.equal(w.items[3].verification.deep,'complete');
 const single={id:'empty',ids:['2']};
 verifyXql(w,single,{rows:[result.rows[0]]},()=>null);
 assert.deepEqual(single.matchedIds,[]);
});
test('No original or generic ID-only evidence cannot validate a verdict. Partial FP needs positive evidence',()=>{
 assert.deepEqual(linkedRecords('elastic',{original:false},{events:[{}]}),[]);
 assert.equal(inspect('x',[{issue_id:'x'}],'q').linked,false);
 const docs=[{process:{command_line:'podman info'}}];
 const v=inspect('x',docs,'tenant',true);
 const f={...finding,evidenceRef:v.ref,justification:'known inventory job'};
 assert.throws(()=>validateFinding(f,v,'x',docs),/POSITIVE_BENIGN/);
 validateFinding({...f,benignEvidence:'matches approved inventory script'},v,'x',docs);
});
test('XSIAM raw danger schedules one pivot and cannot replace ID-specific XQL proof',async()=>{
 const {checkRawRisk}=await import('./src/verify-xsiam.mjs');
 const item={issueId:'7',time,causality:'abc'};
 const w={items:[item],jobs:[],id:'raw'};
 checkRawRisk(w,item,{alert_id:7,action_process_image_command_line:risk});
 assert.equal(w.jobs.length,1);
 assert.equal(item.verification.linked,false);
 const source={issue_id:'7',event_type:'process'};
 verifyXql(w,{id:'q',ids:['7']},{rows:[source]},()=>null);
 const proof={actor_process_causality_id:'abc',action_process_image_command_line:risk};
 verifyXql(w,w.jobs[0],{rows:[proof]},()=>null);
 assert.equal(w.jobs.length,1);
 const v=item.verification;
 const f={...finding,verdict:'TP',evidenceRef:v.ref,observed:'process',justification:'encoded execution'};
 assert.throws(()=>validateFinding(f,v,'7',[source],[proof]),/DEEP_OBSERVATION_REQUIRED/);
 validateFinding({...f,deepObserved:risk},v,'7',[source],[proof]);
});
test('An interrupted child check stays partial. No danger is inferred from an outage',async()=>{
 const row={id:'a',parent:{id:'e'},state:'review',original:true};
 const source={'@timestamp':new Date(time).toISOString(),process:{entity_id:'entity',command_line:'podman info'}};
 const data=new Map([['a',{index:'logs-test',original:{_id:'e',_source:source}}]]);
 await verifySiem({platform:'elastic',items:[row],minutes:5},[row],async()=>{throw Error('offline')},storeFor(data));
 assert.equal(row.verification.childIncomplete,true);
 assert.equal(row.verification.partial,true);
 assert.equal(row.verification.deep,undefined);
});
import {markVariants,chainGroups} from './src/behavior-chains.mjs';
function partition(docs){
 const items=docs.map((records,n)=>({id:String(n),verification:inspect(String(n),records,'demo')}));
 markVariants(items,()=> 'same family');
 return {items,chains:chainGroups(items)};
}
test('98 normal runs and two identical unseen commands form exactly two chains, without automatic deep queries',()=>{
 const docs=Array.from({length:100},(_,i)=>[{
   process:{pid:i,entity_id:'proc'+i,command_line:(i<98?'worker sync':'worker export')+' --job-id='+i},
   source:{port:30000+i},'@timestamp':new Date(time+i).toISOString(),session_id:'session'+i
 }]);
 const {items,chains}=partition(docs);
 assert.deepEqual(chains.map(c=>c.ids.length),[98,2]);
 assert.deepEqual(chains[1].differences,['command']);
 assert.equal(items[98].verification.chainId,items[99].verification.chainId);
 assert.ok(items[98].verification.outlier);
 assert.equal(coverage(items).danger,0);
 assert.notEqual(items[0].verification.ref,items[1].verification.ref);
});
test('missing fields are unresolved, not a new variant or proof of the common chain',()=>{
 const {items,chains}=partition([[{process:{name:'worker',command_line:'sync'}}],[{process:{name:'worker'}}]]);
 assert.equal(chains.length,1);
 assert.equal(items[1].verification.chainId,undefined);
 assert.deepEqual(items[1].verification.comparisonGap,['command']);
});
test('QRadar distinguishes actual step order from response ordering and repeated events',()=>{
 const login={event_name:'login',starttime:time},transfer={event_name:'transfer',starttime:time+100};
 const {chains}=partition([[login,transfer],[transfer,login],[login,{...login,starttime:time+10},transfer],[transfer,{...login,starttime:time+200}]]);
 assert.deepEqual(chains.map(c=>c.ids.length),[3,1]);
 assert.deepEqual(chains[1].differences,['order']);
});
test('XSIAM action changes split a chain even with no known danger signature',()=>{
 const w={items:['1','2','3'].map(issueId=>({issueId,rule:'r',host:'host'})),jobs:[]};
 verifyXql(w,{id:'q',ids:['1','2','3']},{rows:w.items.map(i=>({alert_id:i.issueId,event_type:'process',action_process_image_name:i.issueId==='3'?'new-agent':'monitor'}))},()=>null);
 assert.deepEqual(chainGroups(w.items).map(g=>g.ids),[['1','2'],['3']]);
 assert.equal(w.jobs.length,0);
});
