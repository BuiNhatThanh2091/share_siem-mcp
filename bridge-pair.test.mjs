import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:net';
import {randomBytes} from 'node:crypto';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {setTimeout as delay} from 'node:timers/promises';
test('F12 independent processes share owner and route replies by job, including reversed completion',async()=>{
 const portProbe=createServer();
 await new Promise(r=>portProbe.listen(0,'127.0.0.1',r));
 const port=portProbe.address().port;
 await new Promise(r=>portProbe.close(r));
 const url='http://127.0.0.1:'+port;
 const token=randomBytes(32).toString('hex');
 const env={...process.env,SIEM_FIXTURE_BRIDGE_PORT:String(port),SIEM_EXTENSION_TOKEN:token};
 const run=tag=>promisify(execFile)(process.execPath,['--input-type=module','-e',`
  import {extensionCommand} from './src/extension-bridge.mjs';
  const keep=setTimeout(()=>{},9000);
  try{console.log(await extensionCommand({id:'duplicate',operation:'fixture',tag:'${tag}'}))}finally{clearTimeout(keep)}
 `],{env,windowsHide:true});
 async function post(path,body,auth=token){
   return fetch(url+path,{method:'POST',headers:{authorization:'Bearer '+auth},body:JSON.stringify(body)});
 }
 async function next(){
   for(let i=0;i<150;i++){
     const response=await post('/next').catch(()=>null);
     if(response?.status===200)return response.json();
     await delay(30);
   }
   throw Error('NO_FIXTURE_JOB');
 }
 const first=run('one'),a=await next();
 const second=run('two'),b=await next();
 assert.notEqual(a.id,b.id);
 assert.notEqual(a.clientId,b.clientId);
 assert.equal((await post('/next',null,'wrong')).status,403);
 for(const job of [b,a])assert.equal((await post('/result/'+job.id,{ok:true,value:job.tag})).status,204);
 assert.equal((await first).stdout.trim(),'one');
 assert.equal((await second).stdout.trim(),'two');
});
test('F12 sent timeout and oversized reply leave no job to replay',async()=>{
 const probe=createServer();
 await new Promise(r=>probe.listen(0,'127.0.0.1',r));
 const port=probe.address().port;
 await new Promise(r=>probe.close(r));
 process.env.SIEM_FIXTURE_BRIDGE_PORT=String(port);
 process.env.SIEM_FIXTURE_TIMEOUT='1000';
 const token=process.env.SIEM_EXTENSION_TOKEN=randomBytes(32).toString('hex');
 const {extensionCommand}=await import('./src/extension-bridge.mjs?timeout');
 const post=(path,body)=>fetch('http://127.0.0.1:'+port+path,{method:'POST',headers:{authorization:'Bearer '+token},body});
 const keep=setTimeout(()=>{},5000);
 try{
  const timeout=assert.rejects(extensionCommand({operation:'fixture'}),/EDGE_EXTENSION_BRIDGE_RESULT_TIMEOUT/);
  await delay(50);
  assert.equal((await post('/next')).status,200);
  await timeout;
  assert.equal((await post('/next')).status,204);
  const large=assert.rejects(extensionCommand({operation:'fixture'}),/RESULT_TOO_LARGE/);
  await delay(30);
  const job=await (await post('/next')).json();
  assert.equal((await post('/result/'+job.id,'a'.repeat(8000001))).status,413);
  await large;
  assert.equal((await post('/next')).status,204);
 }finally{clearTimeout(keep)}
});
