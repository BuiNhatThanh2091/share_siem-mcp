import test from 'node:test';
import assert from 'node:assert/strict';
import {collectOpen,parseOffenseRow} from './src/qr-inventory.mjs';
test('VDSC dismissal code 2 applies only to the observed unlabeled row shape',()=>{
  const row={rowId:'40321',values:['','40321'],labels:[],
    attributes:{archived:'0',dismissedcode:'2',starttimeabs:'1797817726374'}};
  const origin='https://qradar-vdsc.your-domain.example.com';
  assert.equal(parseOffenseRow(row,origin).status,'CLOSED');
  assert.equal(parseOffenseRow(row,'https://qradar-aeon.your-domain.example.com').status,'UNKNOWN');
  assert.equal(parseOffenseRow({...row,labels:['Open']},origin).status,'UNKNOWN');
});
import {qradar} from './src/adapters.mjs';
const from='2026-12-20T00:00:00Z',to='2026-12-20T01:00:00Z';
const row=(id,start_time)=>({id,start_time});
test('QR web paging includes start, excludes end, stops below start',async()=>{
  const pages=[[row(5,Date.parse(to)),row(4,Date.parse(to)-1)],[row(3,Date.parse(from)),row(2,Date.parse(from)-1)]];
  const r=await collectOpen(async n=>({rows:pages[n-1],total:5}),from,to);
  assert.deepEqual(r.offenses.map(x=>x.id),[4,3]);
  assert.equal(r.pagesRead,2);
});
test('QR web rejects repeated pages',async()=>{
  await assert.rejects(collectOpen(async()=>({rows:[row(1,Date.parse(from))],total:2}),from,to),/LIST_CHANGED/);
});
test('Unsupported filters and 401 propagate without changing scope',async()=>{
  for(const [status,timeField,code] of [['all','start_time',403],['open','close_time',403],['open','start_time',401]]){
    await assert.rejects(qradar(async()=>{throw Error('qr_HTTP_'+code)},{operation:'inventory',from,to,status,timeField}),new RegExp('qr_HTTP_'+code));
  }
});
test('Closed by close time includes offenses started earlier and requires an actual close time',async()=>{
  const closed={id:7,status:'CLOSED',start_time:Date.parse(from)-1000,close_time:Date.parse(from)};
  const call=async()=>{throw Error('qr_HTTP_403')};
  call.qrTab={url:()=> 'https://qradar-vdsc.your-domain.example.com/',evaluate:async(fn,args)=>{
    assert.equal(args.includeClosed,true);
    return {total:1,rows:[closed]};
  }};
  const args={operation:'inventory',from,to,status:'closed',timeField:'close_time'};
  assert.equal((await qradar(call,args)).offenses[0].id,7);
  delete closed.close_time;
  const partial=await qradar(call,args);
  assert.equal(partial.rangeVerified,false);
  assert.equal(partial.unverified[0].id,7);
});
test('Mixed status rows preserve verified Closed IDs and report unknown rows',async()=>{
  const call=async()=>{throw Error('REST must not be used')};
  call.qrOpenPage=async()=>({total:2,rows:['21','22'].map(rowId=>({
    rowId,values:['',rowId],labels:rowId==='21'?['Closed']:[],
    attributes:{starttimeabs:String(Date.parse(from)),archived:'0',dismissedcode:'2'}
  }))});
  const result=await qradar(call,{operation:'inventory',from,to,status:'closed'});
  assert.deepEqual(result.offenses.map(row=>row.id),[21]);
  assert.equal(result.partial,true);
  assert.equal(result.unverified[0].id,22);
});
