import test from 'node:test';
import assert from 'node:assert/strict';
import {makeWorkflow,checkRegular,sop} from './src/workflow.mjs';
import {routeFor} from './src/investigate.mjs';
import {verifyFillSource,permitInvestigatedFill} from './vendor/soc-mcp-lite-next/src/investigation-gate.mjs';
const c={caseId:'123',routeId:'route-123',owner:'u',status:'Open',title:'x',customer:'aeon',description:'',tags:[]};
const items=['a','b'].map(alertId=>({alertId}));
const target={caseId:123,customer:'aeon'};
const analysis=Object.fromEntries('priority verdict attack outcome impact risk next recommendation when what protection where who'.split(' ').map(k=>[k,'Observed '+k]));
analysis.priority='Medium';
const findings=items.map(a=>({reference:a.alertId,eventIndex:0,explanation:'Time and host match'}));
async function setup(){
 const snap={caseRecord:{...c},inventory:{alerts:items,totalAlerts:2,inventoryComplete:true}};
 const writes=[];
 const flow=makeWorkflow({inspect:async()=>snap,read:async(_,item)=>({platform:'qradar',id:item.alertId,source:'offense',events:[{sourceip:'192.0.2.1',starttime:1710000000000,password:'omit'}]}),write:async(c,draft)=>writes.push(draft)});
 const begin=await flow({...target,step:'begin'});
 const call=(step,args)=>flow({...target,investigationId:begin.investigationId,step,...args});
 return {snap,call,writes};
}
test('noibo stays separate and a legacy regular draft is refused',()=>{
 assert.throws(()=>checkRegular({...c,tags:[' NoiBo ']}),/NOIBO/);
 verifyFillSource({...c,tags:['noibo']},{});
 assert.throws(()=>verifyFillSource(c,{analysisPerformed:true}),/REGULAR_CASE/);
 const p={descriptionBefore:'',action:'FILL_ONLY'};
 permitInvestigatedFill(p);verifyFillSource(c,p);
 assert.throws(()=>verifyFillSource(c,p),/REGULAR_CASE/);
});
test('source selection cannot use BMS for HSC or arbitrary references',()=>{
 assert.throws(()=>routeFor('hsc',{alertId:'a'.repeat(64)},['https://bms.your-domain.example.com/s/bms']),/SPACE_REQUIRED/);
 assert.throws(()=>routeFor('hsc',{alertId:'123',source:'QRadar'},[]),/UNVERIFIED/);
 assert.equal(routeFor('aeon',{alertId:'123',source:'QRadar'},[]).platform,'qradar');
 assert.equal(routeFor('dlvn',{alertId:'x',source:'Falcon'},[]).platform,'crowdstrike');
});
test('case data, supplied results and partial coverage cannot permit preview',async()=>{
 const {call,writes}=await setup();
 const blocked=await call('preview',{events:[{}],analysis,findings});
 assert.equal(blocked.state,'NEED_EVIDENCE');
 assert.deepEqual(blocked.missing,['a','b']);
 assert.equal(blocked.previewId,undefined);
 await assert.rejects(call('trace',{reference:'unknown'}),/REFERENCE/);
 await call('trace',{reference:'a'});
 const incomplete=await call('fill',{});
 assert.equal(incomplete.state,'NEED_EVIDENCE');
 assert.deepEqual(incomplete.missing,['b']);
 await assert.rejects(call('trace',{customer:'other'}),/BEGIN_CASE/);
 assert.equal(writes.length,0);
});
test('fixed 15 labels, real rows and one-use preview, simulated writer only',async()=>{
 const {call,writes}=await setup();
 for(const reference of ['a','b'])await call('trace',{reference});
 const automatic=await call('preview',{analysis,findings:[]});
 assert.equal(automatic.state,'PREVIEW_ONLY');
 assert.match(automatic.descriptionDraft,/sourceip=192.0.2.1/);
 const p=await call('preview',{analysis,findings});
 assert.equal(writes.length,0);
 assert.equal(p.descriptionDraft.match(/^- \*\*/gm).length,15);
 assert.match(p.descriptionDraft,/sourceip=192.0.2.1/);
 assert.doesNotMatch(p.descriptionDraft,/omit/);
 await assert.rejects(call('fill',{previewId:'wrong'}),/PREVIEW/);
 await call('fill',{previewId:p.previewId});
 assert.deepEqual(writes,[p.descriptionDraft]);
 await assert.rejects(call('fill',{previewId:p.previewId}),/BEGIN_CASE/);
 assert.match(sop().guide,/noibo/);
});
test('changed case invalidates draft',async()=>{
 const {call,writes,snap}=await setup();
 for(const reference of ['a','b'])await call('trace',{reference});
 const p=await call('preview',{analysis,findings});
 snap.caseRecord.owner='other';
 await assert.rejects(call('fill',{previewId:p.previewId}),/CASE_CHANGED/);
 assert.equal(writes.length,0);
});

