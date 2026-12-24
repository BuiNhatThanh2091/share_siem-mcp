import {registerHooks} from 'node:module';
import test from 'node:test';
import assert from 'node:assert/strict';
const calls=[];
const origin='https://qradar-vdsc.your-domain.example.com';
const browserSource='edge_extension';
globalThis.mockEdgeTransport=async job=>{
 calls.push(job.operation);
 if(job.origin)assert.equal(job.origin,origin);
 switch(job.operation){
  case 'tabs':return [{id:8,url:origin+'/console/qradar/jsp/QRadar.jsp'}];
  case 'qr_recent_events':return {id:job.offenseId,endTime:1797817726374,events:[]};
  case 'qr_ariel':assert.match(job.query,/INOFFENSE\(40321\)/);return {status:'COMPLETED',rows:[{event_name:'test'}]};
  case 'xsiam_post':
    if(job.path.endsWith('/conversations'))return [{id:'thread',title:'existing'}];
    if(job.path.endsWith('/start_investigation'))return {reply:'query-id'};
    throw Error('UNEXPECTED_XSIAM_POST');
  case 'xsiam_stream':return {threadId:job.threadId};
  case 'elastic_spaces':return ['https://ssd.your-domain.example.com'];
  default:throw Error('UNEXPECTED_COMMAND');
 }
};
const hooks=registerHooks({load(url,ctx,next){
 if(url.endsWith('/extension-bridge.mjs'))return {format:'module',shortCircuit:true,source:'export const extensionCommand=globalThis.mockEdgeTransport'};
 if(url.endsWith('/edge.mjs'))return {format:'module',shortCircuit:true,source:'export function edge(){throw Error("UNEXPECTED_CDP")} export const retryRead=edge,diagnostic=edge,detachEdge=edge'};
 return next(url,ctx);
}});
test('transport isolation for QRadar trace, XQL, Agentic and Elastic spaces',async()=>{
 try{
 const {trace}=await import('./src/trace.mjs');
 const {agentic,xql}=await import('./src/ocb.mjs');
 const {spaces}=await import('./src/remote.mjs');
 const result=await trace({platform:'qradar',id:'40321',qradarOrigin:origin,browserSource});
 assert.equal(result.events[0].event_name,'test');
 assert.deepEqual(await spaces({browserSource}),['https://ssd.your-domain.example.com']);
 assert.equal((await agentic({browserSource,readExisting:true,prompt:'existing'})).threadId,'thread');
 const job=await xql({browserSource,query:'dataset = xdr_data | limit 1',timeRange:'2026-12-21T01:00:00Z to 2026-12-21T02:00:00Z',attempts:0});
 assert.equal(job.id,'query-id');
 assert.deepEqual(calls,['tabs','qr_recent_events','tabs','qr_ariel','elastic_spaces','xsiam_post','xsiam_stream','xsiam_post']);
 }finally{hooks.deregister();delete globalThis.mockEdgeTransport;}
});
