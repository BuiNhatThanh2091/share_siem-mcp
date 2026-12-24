import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {Client} from '@modelcontextprotocol/sdk/client/index.js';
import {StdioClientTransport} from '@modelcontextprotocol/sdk/client/stdio.js';

test('F09 fixture stdio resumes in a fresh process with no operational tools',async()=>{
 const run='pilot-'+randomUUID();
 let workloadId;
 for(const name of ['client-one','client-two']){
  const client=new Client({name,version:'1'});
  await client.connect(new StdioClientTransport({command:process.execPath,args:['fixture-server.mjs','B','F09',run]}));
  try{
   assert.deepEqual((await client.listTools()).tools.map(t=>t.name),['siem_mode_a']);
   const call=async args=>{
     const reply=await client.callTool({name:'siem_mode_a',arguments:args});
     if(reply.isError)throw Error(reply.content[0].text);
     return JSON.parse(reply.content[0].text);
   };
   const state=await call({step:'begin'});
   if(!workloadId)workloadId=state.workloadId;
   assert.equal(state.workloadId,workloadId);
   const status=await call({workloadId,step:'status'});
   assert.equal(status.states.recorded,67);
   assert.equal(status.progress.remaining,33);
   const clusters=await call(status.next.arguments);
   assert.equal(clusters.next.arguments.step,'evidence');
   const page=await call(clusters.next.arguments);
   assert.equal(page.rows.length,10);
   assert.equal(page.next.arguments.offset,10);
   assert.equal((await call(page.next.arguments)).rows.length,10);
  }finally{await client.close()}
 }
});
