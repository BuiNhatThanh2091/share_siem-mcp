import {fixtureSource,queries} from './fixture-source.mjs';
import {mkdtempSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {tmpdir} from 'node:os';
import {execFileSync} from 'node:child_process';
import assert from 'node:assert/strict';
const [variant,dir,phase]=process.argv.slice(2);
if(!variant){
 for(const v of ['B','A']){
  const d=mkdtempSync(join(tmpdir(),'soc-cache-'));
  for(const p of ['C0','C1'])process.stdout.write(execFileSync(process.execPath,['cache-replay.mjs',v,d,p],{windowsHide:true}));
 }
}else{
 const url=fixtureSource(resolve(variant==='A'?'../siem-baseline-00':'.'),dir);
 const {siemModeA}=await import(url('siem-mode-a'));
 const source=globalThis.syntheticRead;
 const ids=Array.from({length:100},(_,n)=>String(n+1));
 for(const scenario of phase==='C0'?['C0']:['C1','C2','C3']){
  globalThis.syntheticRead=async a=>{
   const r=await source(a);
   if(scenario==='C3'&&a.id==='45')r.events[1].outcome='success';
   return r;
  };
  const start=queries.length;
  const {workloadId}=await siemModeA({step:'begin',platform:'qradar',ids,browserSource:'edge_extension'});
  const call=(step,args={})=>siemModeA({step,workloadId,compact:true,limit:100,...args});
  while((await call('status')).running)await new Promise(r=>setTimeout(r,50));
  const {rows}=await call('evidence',{state:'review'});
  if(rows.length)await call('record',{findings:rows.map(r=>({id:r.id,verdict:'FP',behavior:'fixture',evidence:'fixture',observed:'login',evidenceRef:r.verification.ref,justification:'fixture',outcome:'fixture',priority:'Low',impact:'fixture',protection:'fixture'}))});
  const report=await call('finalize');
  assert.deepEqual(report.rows.map(x=>x.id),ids);
  assert.equal(report.partial,false);
  const changed=rows.some(r=>r.id==='45'&&r.verification.outlier);
  if(variant==='B'&&scenario==='C3')assert.ok(changed);
  console.log(JSON.stringify({variant,scenario,review:rows.length,reused:report.states.reused??0,reads:queries.length-start,changed,bytes:Buffer.byteLength(JSON.stringify(report))}));
 }
}
