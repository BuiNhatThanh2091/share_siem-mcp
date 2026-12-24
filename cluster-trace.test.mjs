import test from 'node:test';
import assert from 'node:assert/strict';
import {clusterTrace} from './src/cluster-trace.mjs';
import {timeGroups} from './src/time-groups.mjs';
test('QRadar and XSIAM windows cross clock boundaries but isolate missing times',()=>{
 assert.deepEqual(timeGroups([900001,899999,null,1800001],x=>x,15),[[899999,900001],[1800001],[null]]);
});
import {retryRead,diagnostic} from './src/edge.mjs';
import {capturedRange} from './src/alerts-view.mjs';
const mockStore={read:()=>null,save:()=>{},compareAssessment:()=>({reusable:false})};
test('1000 originals share context without inheriting a truncation flag',async()=>{
 const w={id:'bulk',minutes:15,eventLimit:20,tenant:'demo'};
 const rows=Array.from({length:1000},(_,i)=>({id:String(i),parent:{id:String(i),index:'logs-demo'}}));
 const time='2026-12-20T00:00:00Z';
 const doc=id=>({_id:id,_source:{'@timestamp':time,host:{name:'worker'},process:{command_line:'job',parent:{entity_id:'p'}}}});
 await clusterTrace(async(path,{data:{params:{body}}})=>{
   const ids=body.query.ids?.values;
   if(ids)return {hits:{total:ids.length,hits:ids.map(doc)}};
   return {hits:{total:1000,hits:[doc('1')]},aggregations:{perTime:{buckets:{[Date.parse(time)]:{doc_count:1000}}}}};
 },w,rows,false,mockStore);
 assert.equal(w.clusterStats.originalQueries,10);
 assert.equal(w.clusterStats.contextQueries,1);
 assert.ok(rows.every(r=>r.original && r.contextSampled && !r.truncated && r.state==='review'));
});
test('only a unique matching source identifier can recover a missing ancestor',async()=>{
 const time='2026-12-20T00:00:00Z';
 const rows=['a','b','c'].map(id=>({id,parent:{id,index:'logs-demo'},originalTime:time,links:id==='b'?{}:{'event.id':'x'}}));
 const doc={_id:'other',_source:{'@timestamp':time,event:{id:'x'}}};
 await clusterTrace(async(path,{data:{params:{body}}})=>({
   hits:{total:0,hits:[]},aggregations:body.aggs?.byAlert?{byAlert:{buckets:[1,1,2].map(doc_count=>({doc_count,candidate:{hits:{hits:[doc]}}}))}}:undefined
 }),{id:'links',minutes:10,eventLimit:20},rows,false,mockStore);
 assert.equal(rows[0].linkType,'SOURCE_ID');
 assert.equal(rows[1].warning,'TIMESTAMP_ONLY');
 assert.equal(rows[2].original,false);
 assert.equal(rows[2].truncated,true);
});
test('batch originals, split different command, cache contexts, preserve IDs',async()=>{
 const mem=new Map(),store={read:k=>mem.get(JSON.stringify(k)),save:(k,v)=>mem.set(JSON.stringify(k),v),compareAssessment:()=>({reusable:false})};
 const w={id:'x',minutes:10,eventLimit:10,tenant:'demo'};
 const rows=['a','b','c'].map(id=>({id,parent:{id,index:'logs-demo'},clusterId:'same'}));
 let calls=0;
 const call=async(path,{data:{params:{body}}})=>{
  calls++;
  const hits=(body.query.ids?.values??[]).map(id=>({_id:id,_source:{'@timestamp':'2026-12-20T00:00:00Z',host:{name:'host'},process:{command_line:id==='c'?'other':'job'}}}));
  return {hits:{hits,total:hits.length}};
 };
 await clusterTrace(call,w,rows,false,store);
 assert.equal(calls,3);
 assert.equal(rows[0].behaviorId,rows[1].behaviorId);
 assert.notEqual(rows[1].behaviorId,rows[2].behaviorId);
 for(const r of rows)assert.equal(store.read(['siem-evidence','x',r.id]).original._id,r.id);
 await clusterTrace(call,w,rows,false,store);
 assert.equal(calls,4);
 await clusterTrace(call,w,rows,true,store);
 assert.equal(calls,7);
});
test('recover transient tab and preserve explicit errors',async()=>{
 assert.equal(await retryRead(i=>{if(!i)throw Error('Execution context was destroyed');return i}),1);
 assert.equal(diagnostic(Error('connect ECONNREFUSED 127.0.0.1')),'EDGE_CONNECTION_LOST');
 await assert.rejects(retryRead(()=>{throw Error('LOGIN_REQUIRED')}),/LOGIN_REQUIRED/);
});
test('read the actual Kibana global time range',()=>{
 const from='2026-12-19T18:00:00Z',to='2026-12-20T02:00:00Z';
 assert.deepEqual(capturedRange({bool:{filter:{bool:{filter:[{range:{'@timestamp':{gte:from,lte:to}}}]}}}}),{from,to});
});
