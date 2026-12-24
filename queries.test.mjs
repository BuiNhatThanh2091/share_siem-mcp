import test from 'node:test';
import assert from 'node:assert/strict';
import {queryText} from './src/ariel.mjs';
import {languageSearch,elastic} from './src/adapters.mjs';
import {activeSpace} from './src/remote.mjs';

const scope={viewId:'view',from:'2026-12-19T19:05:00Z',to:'2026-12-19T19:06:00Z'};
const views={data_view:[{id:'view',title:'logs-example*',timeFieldName:'@timestamp'}]};
test('AQL custom aggregation and classic offense mode do not mix',()=>{
 const query="SELECT sourceip,COUNT(*) AS n FROM events GROUP BY sourceip LAST 10 MINUTES";
 assert.equal(queryText({query}),query);
 assert.throws(()=>queryText({query,id:2}));
 assert.throws(()=>queryText({query:'SELECT * FROM events; SELECT * FROM flows'}));
 assert.throws(()=>queryText({query:'DELETE FROM events'}));
 assert.match(queryText({id:44,start:'2026-12-19 01:00:00',stop:'2026-12-19 02:00:00'}),/INOFFENSE\(44\)/);
});
test('KQL remains an expression and is limited to the selected time range',async()=>{
 const query='host.name: "unit" and not process.name: "sh"';
 const result=await languageSearch(async(path,opts)=>{
 if(!opts)return views;
 const {body,index}=opts.data.params;
 assert.equal(index,'logs-example*');
 assert.deepEqual(body.query.bool.filter,[{range:{'@timestamp':{gte:scope.from,lt:scope.to}}},{kql:{query}}]);
 return {rawResponse:{hits:{hits:[]}}};
 },{...scope,query,lang:'kql'});
 assert.deepEqual(result.events,[]);
});
test('ES|QL rejects a different index and incomplete results',async()=>{
 const query='FROM logs-example* | STATS n=COUNT(*)';
 await assert.rejects(languageSearch(async()=>views,{...scope,query:'FROM logs-other*',lang:'esql'}),/FROM_MUST_MATCH_VIEW/);
 await assert.rejects(languageSearch(async(path,o)=>o?{isPartial:true}:views,{...scope,query,lang:'esql'}),/INCOMPLETE/);
});
test('an alert with multiple parents does not silently trace the first one',async()=>{
 const parents=['a','b'].map(id=>({type:'event',id,index:'logs-example'}));
 const source={'kibana.alert.ancestors':parents};
 const result=await elastic(async()=>({hits:{hits:[{_source:source}]}}),{operation:'trace'});
 assert.equal(result.state,'SELECT_ANCESTOR_ID');
 assert.deepEqual(result.parents,parents);
});
test('only a signed-in application URL is eligible for Kibana routing',()=>{
 assert.equal(activeSpace('https://bms.your-domain.example.com/s/bms/app/discover'),'https://bms.your-domain.example.com/s/bms');
 assert.equal(activeSpace('https://bms.your-domain.example.com/s/bms/login'),null);
 assert.equal(activeSpace('https://example.com/s/bms/app/discover'),null);
});
import {caseLinks} from './src/links.mjs';
test('TheHive reference alone cannot cross customer spaces',()=>{
 const spaces=['https://bms.your-domain.example.com/s/bms'];
 const alerts=[{alertId:'a'.repeat(64),type:'threshold'}];
 const ref=customer=>caseLinks({caseId:1,customer,alerts,spaces})[0];
 assert.equal(ref('hsc').state,'MATCHING_SPACE_REQUIRED');
 assert.equal(ref('bms').args.spaceUrl,spaces[0]);
});
