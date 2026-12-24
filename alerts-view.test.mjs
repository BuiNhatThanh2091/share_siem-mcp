import test from 'node:test';
import assert from 'node:assert/strict';
import {timedUrl} from './src/alerts-view.mjs';
import {elastic} from './src/adapters.mjs';

test('Alerts keeps filters and KQL while replacing relative global time with Vietnam shift',()=>{
  const u=new URL('https://test.invalid/s/demo/app/security/alerts');
  u.searchParams.set('timerange','(global:(linkTo:!(timeline),timerange:(from:now-1h,kind:relative,to:now)))');
  u.searchParams.set('pageFilters','!((exclude:!f,fieldName:kibana.alert.workflow_status,selectedOptions:!(open),title:Status),(fieldName:host.name,selectedOptions:!(server)))');
  u.searchParams.set('query','host.name: server');
  const params=status=>new URL(timedUrl(u.href,'2026-12-20T01:00:00+07:00','2026-12-20T08:19:00+07:00',status)).searchParams;
  for(const k of ['query','pageFilters'])assert.equal(params('view').get(k),u.searchParams.get(k));
  assert.match(params().get('timerange'),/2026-12-19T18:00:00.000Z.*2026-12-20T01:19:00.000Z/);
  assert.match(params('closed').get('pageFilters'),/!\(closed\).*!\(server\)/);
});

test('Captured DSL survives pagination with hidden exclusions',async()=>{
  const query={bool:{must_not:[{exists:{field:'kibana.alert.building_block_type'}}]}};
  const cursor=[1,'abc'];
  const call=async(path,{data:{params}})=>{
    assert.deepEqual(params.body.query,query);
    assert.deepEqual(params.body.search_after,cursor);
    return {hits:{total:0,hits:[]}};
  };
  await elastic(call,{operation:'inventory',spaceUrl:'https://test.your-domain.example.com/s/demo',from:'2026-12-19T18:00:00Z',to:'2026-12-20T01:19:00Z',view:{query},cursor});
});
