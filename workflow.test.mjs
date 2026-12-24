import test from 'node:test';
import assert from 'node:assert/strict';
import { traceCache } from './src/trace.mjs';
import { preview } from './src/cases.mjs';
import { REQUIRED_CLOSE_TASKS } from './vendor/soc-mcp-lite-next/src/close-plan.mjs';

test('reuse matching reads only, isolate workloads, expire and refresh',async()=>{
  let time = 100;
  let calls = 0;
  const read = traceCache(async()=>++calls,()=>time,120);
  const scope = {platform:'elastic',workloadId:'one',id:'a'};
  const [first,second] = await Promise.all([read(scope),read(scope)]);
  assert.equal(first.result,second.result);
  assert.equal(second.reuse,'in_flight');
  assert.equal((await read({...scope,workloadId:'two'})).result,2);
  assert.equal((await read(scope)).result,1);
  time+=120;
  assert.equal((await read(scope)).result,3);
  assert.equal((await read({...scope,refresh:true})).result,4);
  assert.equal((await read({...scope,minutes:5})).result,5);
});

test('failed requests can retry',async()=>{
  let count=0;
  const read=traceCache(async()=>{
    if (!count++) throw Error('temporary');
    return 'ok';
  });
  await assert.rejects(read({id:'1'}),/temporary/);
  assert.equal((await read({id:'1'})).result,'ok');
});

test('preview uses live task policy and never approves a case',()=>{
  const record={status:'Open'};
  const tasks=REQUIRED_CLOSE_TASKS.map((title,id)=>({title,id,status:id?'Waiting':'Completed'}));
  const plan=preview(record,tasks);
  assert.equal(plan.previewOnly,true);
  assert.deepEqual(plan.requiredTasks.map(t=>t.effect),['SKIP_ALREADY_COMPLETED','COMPLETE_BEFORE_CLOSE']);
  assert.equal(preview(record,tasks.slice(1)).state,'PENDING_REVIEW');
  assert.equal(preview(record,[...tasks,tasks[0]]).state,'PENDING_REVIEW');
  assert.equal(preview({status:'Resolved'},tasks).state,'INELIGIBLE');
});
