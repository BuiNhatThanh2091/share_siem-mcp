import {fixtureSource,queries} from './fixture-source.mjs';
import {tmpdir} from 'node:os';
import {mkdtempSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {setTimeout as wait} from 'node:timers/promises';
import assert from 'node:assert/strict';
const [variant,journal,prior]=process.argv.slice(2);
if(!variant){
 for(const version of ['A','B']){
   const dir=mkdtempSync(join(tmpdir(),'siem-'+version+'-'));
   function phase(id){
     const stdout=execFileSync(process.execPath,[fileURLToPath(import.meta.url),version,dir,...(id?[id]:[])],{encoding:'utf8',windowsHide:true,timeout:60000});
     return JSON.parse(stdout);
   }
   const first=phase(),last=phase(first.workloadId);
   assert.equal(first.queries,100);assert.equal(last.queries,0);
   assert.equal(last.recorded,100);
   if(version==='B')assert.deepEqual(first.outliers,['50','99']);
   console.log(JSON.stringify({version,phases:[first,last].map(({workloadId,...metrics})=>metrics)}));
 }
}else{
 const root=resolve(variant==='A'?'../siem-baseline-00':'.');
 const url=fixtureSource(root,journal);
 const {siemModeA}=await import(url('siem-mode-a'));
 const {guided}=variant==='B'?await import(url('guided')):{};
 const ids=Array.from({length:100},(_,n)=>String(n+1));
 const start=performance.now();
 let bytes=0,calls=0,workloadId=prior;
 async function call(step,more={}){
   const a={workloadId,step,compact:true,...(guided?{responseProfile:'guided'}:{}),...more};
   const raw=await siemModeA(a);
   const result=guided?guided('siem_mode_a',a,raw):raw;
   bytes+=Buffer.byteLength(JSON.stringify(result));calls++;
   return result;
 }
 const begin=prior?await call('resume'):await call('begin',{ids,platform:'qradar',browserSource:'edge_extension'});
 workloadId=begin.workloadId;
 let status;
 do{await wait(100);status=await call('status')}while(status.running);
 assert.equal(status.states.review,prior?33:100);
 const {rows}=await call('evidence',{limit:100,state:'review'});
 const outliers=rows.filter(r=>r.verification.outlier).map(r=>r.id).sort();
 const batch=rows.sort((a,b)=>Number(a.id)-Number(b.id)).slice(0,prior?33:67);
 await call('record',{findings:batch.map(r=>({id:r.id,evidenceRef:r.verification.ref,observed:'login',verdict:'FP',
  behavior:'synthetic login',evidence:'fixture login',priority:'Low',impact:'fixture',outcome:'test',
  justification:'controlled fixture',protection:'fixture only',benignEvidence:'synthetic replay'}))});
 const report=await call(prior?'finalize':'report',{limit:100});
 assert.deepEqual(report.rows.map(r=>r.id),ids);
 assert.equal(report.partial,!prior);
 const beforeWarm=bytes;
 const cold=await call('report',{limit:100});
 const coldBytes=bytes-beforeWarm;
 const beforeRepeat=bytes;
 const warm=await call('report',{limit:100,...(guided?{ifSnapshotId:cold.snapshotId}:{})});
 if(guided)assert.equal(warm.unchanged,true);
 const warmBytes=bytes-beforeRepeat;
 console.log(JSON.stringify({workloadId,recorded:report.states.recorded,outliers,queries:queries.length,calls:calls-2,bytes:beforeWarm,coldBytes,warmBytes,ms:Math.round(performance.now()-start)}));
}
