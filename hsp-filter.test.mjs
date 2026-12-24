import test from 'node:test';
import assert from 'node:assert/strict';
import {surveyCases} from './edge-extension/hspSurvey.mjs';

const origin='https://hsp.your-domain.example.com';
async function run(t,filter,rows,dropdown=false){
  const name=origin+'/api/mock/cases/backlog?tenant_id=bms&assignee_filter=';
  const entries=[{name:name+filter,initiatorType:'fetch',startTime:0}];
  const calls=[];
  const menu={innerText:'Assignee',getClientRects:()=>[1],closest:()=>null,getAttribute:()=>null,click(){}};
  const option={...menu,innerText:'Assigned to me',click(){entries.push({...entries[0],name:name+'mine',startTime:2})}};
  const globals={location:{origin},performance:{now:()=>1,getEntriesByType:()=>entries},
    document:{querySelectorAll:q=>!dropdown?[]:q.includes('combobox')?[menu]:q.includes('listbox')?[option]:[]},
    fetch:async(url,opts)=>{
      calls.push([opts.method,url.searchParams.get('status_filter'),url.searchParams.get('assignee_filter')]);
      return {ok:true,json:async()=>({payload:{rows,total:rows.length}})};
    }};
  for(const [key,value] of Object.entries(globals)){
    const old=Object.getOwnPropertyDescriptor(globalThis,key);
    Object.defineProperty(globalThis,key,{value,configurable:true});
    t.after(()=>{if(old)Object.defineProperty(globalThis,key,old);else delete globalThis[key]});
  }
  const report=await surveyCases({tenantId:'bms',scope:'cases_api',assignedToMe:true});
  return {calls,report};
}
test('HSP dropdown uses only Open and mine even on zero results',async t=>{
  const {calls,report}=await run(t,'all',[],true);
  assert.deepEqual(calls,[['GET','Open','mine']]);
  assert.equal(report.total,0);
});
test('HSP missing filter never falls back to all cases',async t=>{
  const {calls,report}=await run(t,'all',[]);
  assert.equal(report.error,'HSP_ASSIGNED_TO_ME_FILTER_UNAVAILABLE');
  assert.equal(calls.length,0);
});
test('HSP rejects mixed owners before detail lookup',async t=>{
  const {calls,report}=await run(t,'me',['a','b'].map(assignee=>({assignee,status:'Open',id:'c'})));
  assert.equal(report.error,'HSP_ASSIGNEE_FILTER_UNVERIFIED');
  assert.equal(calls.length,1);
});

test('HSP linked alerts accepts flat hits and checks case ownership',async t=>{
  const origin='https://hsp.your-domain.example.com';
  const entry={name:origin+'/api/mock/cases/backlog?tenant_id=bms',initiatorType:'fetch'};
  let id='c1';
  const globals={location:{origin},performance:{getEntriesByType:()=>[entry]},
    fetch:async(url,opts)=>{
      assert.equal(opts.method,'GET');
      const payload=url.pathname.endsWith('/alerts')?{hits:[{_id:'a1',_source:{case_id:id,tenant_id:'bms',title:'test'}}],total:3}:{id:'c1',tenant_id:'bms'};
      return {ok:true,json:async()=>({payload})};
    }};
  for(const [key,value] of Object.entries(globals)){
    const old=Object.getOwnPropertyDescriptor(globalThis,key);
    Object.defineProperty(globalThis,key,{value,configurable:true});
    t.after(()=>{if(old)Object.defineProperty(globalThis,key,old);else delete globalThis[key]});
  }
  const args={scope:'case_alerts',tenantId:'bms',recordId:'c1'};
  const result=await surveyCases(args);
  assert.equal(result.total,3);
  assert.equal(result.rows[0]._id,'a1');
  id='c2';
  assert.equal((await surveyCases(args)).error,'HSP_ALERT_SCOPE_MISMATCH');
});
