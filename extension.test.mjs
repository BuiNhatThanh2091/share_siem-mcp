import test from 'node:test';
import assert from 'node:assert/strict';
import {writeHivePlan} from './src/cases.mjs';
import {makeWorkflow} from './src/workflow.mjs';
import {routeFor} from './src/investigate.mjs';
import {caseLinks} from './src/links.mjs';
const browserSource='edge_extension';
const c={routeId:'abc',caseId:'11',customer:'vdsc',owner:'me',title:'case',severity:3,description:'before',status:'Open',tags:[]};
const task={id:'1',title:'a',group:'x',status:'Waiting'};
const plan={caseId:'11',action:'FILL_CLOSE',descriptionDraft:'after',taskSnapshot:[task],requiredTasks:[task],nativeCloseTasks:[],classification:'False Positive',closeSummary:'sample'};
test('TheHive extension verifies description, tasks, severity and resolution using mocks',async()=>{
 const live={caseRecord:{...c},assignee:'YOUR_THEHIVE_NAME',tasks:[{...task}]},calls=[];
 const inspect=async args=>{assert.equal(args.browserSource,browserSource);return live};
 const send=async ({kind,value})=>{
  calls.push(kind);
  if(kind==='description')live.caseRecord.description=value;
  if(kind==='task')live.tasks[0].status=value;
  if(kind==='resolve')Object.assign(live.caseRecord,value,{severity:2,status:'Resolved'});
  return {ok:true};
 };
 assert.equal((await writeHivePlan(plan,c,send,inspect)).verified,true);
 assert.deepEqual(calls,['description','task','task','resolve']);
});
test('TheHive never writes with changed assignee',async()=>{
 await assert.rejects(writeHivePlan(plan,c,()=>assert.fail(),async()=>({caseRecord:c,assignee:'someone else'})),/ASSIGN_TO_ME_REQUIRED/);
});
test('TheHive followup inherits extension and VDSC tenant',async()=>{
 const item={alertId:'321',source:'QRadar'};
 const flow=makeWorkflow({inspect:async()=>({caseRecord:c,inventory:{alerts:[item],totalAlerts:1,inventoryComplete:true}}),read:async(_,a,o)=>{
 assert.equal(o.browserSource,browserSource);
 return {id:a.alertId,platform:'qradar',source:'test',events:[{}]};
 }});
 const target={caseId:11,customer:'vdsc'};
 const {investigationId}=await flow({...target,browserSource,step:'begin'});
 assert.equal(flow.source(investigationId),browserSource);
 const input={...target,investigationId,step:'trace',reference:'321'};
 await assert.rejects(flow({...input,browserSource:'cdp'}),/SOURCE_CHANGED/);
 await flow(input);
 assert.equal(caseLinks({...target,browserSource,alerts:[item],spaces:[]})[0].args.qradarOrigin,'https://qradar-vdsc.your-domain.example.com');
 const url='https://ssd.your-domain.example.com';
 assert.equal(routeFor('ssd',{alertId:'a'.repeat(64)},[url]).spaceUrl,url);
});
import {alertRequest} from './edge-extension/alertRequest.mjs';
test('Kibana nested positive range and exact time filtering',()=>{
 const from='2026-12-21T00:00:00Z',to='2026-12-21T02:00:00Z';
 const query={bool:{filter:[{bool:{filter:[{range:{'@timestamp':{gte:from,lt:to}}}]}}]}};
 const body={batch:[{request:{pagination:{},ruleTypeIds:['siem.queryRule'],params:{query}}}]};
 assert.deepEqual(alertRequest(body,{inheritTime:true}),{from,to,query,runtime:undefined});
 assert.equal(alertRequest(body,{from:to,to}),undefined);
});
