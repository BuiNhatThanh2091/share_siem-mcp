import test from 'node:test';
import assert from 'node:assert/strict';
import { qradar, elastic } from './src/adapters.mjs';

test('Ariel follows the selected offense through job completion',async()=>{
  const replies = [{id:42,last_updated_time:1797684450000},{search_id:'abc-123'},{status:'EXECUTE'},{status:'COMPLETED'},{events:[{}]}];
  const calls = [];
  const result = await qradar(async(path,options)=>{
    calls.push({path,options});
    return replies.shift();
  },{operation:'events',id:42});
  assert.match(calls[1].options.params.query_expression,/INOFFENSE\(42\)/);
  assert.equal(calls.at(-1).path,'/api/ariel/searches/abc-123/results');
  assert.equal(result.events.length,1);
});
test('Elastic selects the alert ancestor and original time',async()=>{
  const index = '.ds-logs-sophos.xg-bms-2026.12.15-000067';
  const source = {'kibana.alert.ancestors':[{type:'event',index}], 'kibana.alert.original_time':'2026-12-19T11:47:03Z',source:{ip:'192.0.2.5'}};
  const result = await elastic(async(path,{data})=>{
    if(data.params.index===index) {
      assert.deepEqual(data.params.body.query.bool.filter[1],{term:{'source.ip':'192.0.2.5'}});
      return {rawResponse:{hits:{hits:[{_id:'original'}]}}};
    }
    return {rawResponse:{hits:{hits:[{_source:source}]}}};
  },{operation:'trace'});
  assert.equal(result.timestamp,Date.parse(source['kibana.alert.original_time']));
  assert.equal(result.events[0]._id,'original');
});
