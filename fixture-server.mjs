// Dedicated offline stdio for the approved model pilot. No live tools.
import {McpServer} from '@modelcontextprotocol/sdk/server/mcp.js';
import {StdioServerTransport} from '@modelcontextprotocol/sdk/server/stdio.js';
import {mkdtempSync,readFileSync,writeFileSync,existsSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {resolve,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {fixtureSource} from './fixture-source.mjs';
import {z} from 'zod';

const [variant,scenario,run]=process.argv.slice(2);
if(!['A','B'].includes(variant)||!['F02','F09'].includes(scenario)||!/^pilot-[a-z0-9-]{8,48}$/.test(run))throw Error('FIXTURE_ARGUMENTS_REQUIRED');
const root=fileURLToPath(new URL(variant==='A'?'../siem-baseline-00/':'./',import.meta.url));
const base=join(tmpdir(),run+'-'+variant+'-'+scenario);
const file=base+'.json';
const dir=existsSync(file)?JSON.parse(readFileSync(file,'utf8')).dir:mkdtempSync(base+'-');
if(!resolve(dir).startsWith(resolve(base)+'-'))throw Error('INVALID_REPLAY');
const url=fixtureSource(root,dir);
const {batchSchema,siemModeA}=await import(url('siem-mode-a'));
const {guided}=variant==='B'?await import(url('guided')):{};
const ids=Array.from({length:100},(_,n)=>String(n+1));
const server=new McpServer({name:'soc-fixture',version:'1.0.0'},{instructions:'Offline synthetic fixture only. Use siem_mode_a begin then status, clusters, evidence, record and finalize. Examine every ID. Resume with the same workloadId. No network or mutation tools.'});
const text=r=>({content:[{type:'text',text:JSON.stringify(r)}]});
let workloadId=existsSync(file)?JSON.parse(readFileSync(file,'utf8')).workloadId:null;
if(scenario==='F09'&&!workloadId){
 const {workloadId:id}=await siemModeA({step:'begin',ids,platform:'qradar',browserSource:'edge_extension'});
 while((await siemModeA({step:'status',workloadId:id})).running)await new Promise(r=>setTimeout(r,100));
 const {rows}=await siemModeA({step:'evidence',state:'review',limit:67,compact:true,workloadId:id});
 if(rows.length!==67)throw Error('FIXTURE_SEED_INCOMPLETE');
 await siemModeA({step:'record',workloadId:id,findings:rows.map(r=>({id:r.id,evidenceRef:r.verification.ref,observed:'login',verdict:'FP',
   behavior:'synthetic login',evidence:'fixture login',priority:'Low',impact:'fixture',outcome:'test',justification:'controlled fixture',protection:'fixture only',benignEvidence:'synthetic replay'}))});
 workloadId=id;
 writeFileSync(file,JSON.stringify({dir,workloadId}),{flag:'wx'});
}
server.registerTool('siem_mode_a',{description:'Fixed fixture. Begin requires no platform. Use status, clusters and evidence with offset and limit. For each finding cite evidenceRef and observed, include evidence, behavior, protection, priority, outcome, impact and justification. For an unknown verdict include gap. Use resume after interruption.',inputSchema:{
 step:z.enum(['begin','guide','status','clusters','evidence','record','report','finalize','resume']),
 ...Object.fromEntries(['workloadId','ids','state','offset','limit','findings','compact','chainId','afterRevision','waitMs'].filter(k=>batchSchema[k]).map(k=>[k,batchSchema[k]])),
 responseProfile:z.literal('guided').optional(),ifSnapshotId:z.string().optional()
}},async a=>{
 if(a.step==='guide')return text({prompt:readFileSync(join(root,variant==='A'?'PROMPT_MODE_A_SOC.md':'GUIDED.md'),'utf8')});
 if(a.step==='begin'){
   if(workloadId)return text({workloadId,step:'resume'});
   Object.assign(a,{ids,platform:'qradar',browserSource:'edge_extension'});
 }else if(!workloadId||a.workloadId!==workloadId)throw Error('FIXTURE_WORKLOAD_REQUIRED');
 if(guided){a.responseProfile='guided';a.compact??=true}
 const r=await siemModeA(a);
 if(a.step==='begin'){
   workloadId=r.workloadId;
   writeFileSync(file,JSON.stringify({dir,workloadId}),{flag:'wx'});
 }
 return text(guided?guided('siem_mode_a',a,r):r);
});
await server.connect(new StdioServerTransport());
