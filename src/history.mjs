import {qrTenant} from './qr-tenant.mjs';
import {latestAssessment,recordAssessment,compareAssessment} from './assessment.mjs';
import {hash,read,save,lookup} from './journal.mjs';
import {csTrace} from './crowdstrike.mjs';
import {trace} from './trace.mjs';


const inFlight=new Map();
const traceKey=(p,t,id)=>['native-trace',p,t,id];
function version(platform,source){
 if(platform==='qradar'){
 if(source?.last_updated_time)return hash([source.id,source.last_updated_time,source.event_count,source.status]);
 const count=source?.summary?.match(/([\d,]+)\s+events/i)?.[1];
 if(!source?.endTime||!count)return null;
 return hash([source.endTime,count,source.events,source.summary.split('Duration')[0]]);
 }
 return source?._id?hash([source._index,source._id,source._source]):null;
}
export function history(input){
 if(input.operation==='record')return {assessment:recordAssessment(input)};
 const saved=latestAssessment(input);
 const prior=read(traceKey(input.platform,input.tenant.trim().toLowerCase(),input.id));
 const workflow=lookup(input);
 const workflowReport=workflow.report && workflow.recordedAt!==saved.recordedAt ? workflow : undefined;
 return {assessment:saved,workflowReport,lastTrace:prior?{observedAt:prior.observedAt,minutes:prior.minutes,limit:prior.limit}:null};
}
async function nativeTrace(args,tenant){
 const {platform,id,spaceUrl,limit=20,refresh=false}=args;
 const minutes=args.minutes??(platform==='elastic'?15:60);
 const key=traceKey(platform,tenant,id);
 // Alert metadata cannot attest that no late events arrived.
 const result=await trace(args);
 const observedAt=new Date().toISOString();
 const fingerprint=version(platform,result.offense||result.alert);
 if(fingerprint&&result.events?.length&&!result.state){
 save(key,{version:fingerprint,result,observedAt,minutes,limit});
 }else save(key,null);
 return {reuse:'fresh',observedAt,result};
}

export async function persistentTrace(args){
 if(args.browserSource==='edge_extension'&&!(args.platform==='elastic'&&args.spaceUrl)&&!(args.platform==='qradar'&&args.qradarOrigin))throw Error('EDGE_EXTENSION_TARGET_REQUIRED');
 
 if (args.platform==='crowdstrike') {
   if (!args.customer) throw Error('CS_CUSTOMER_REQUIRED');
   const result=await csTrace(args.customer,args.id,args);
   const assessment=compareAssessment({platform:args.platform,tenant:args.customer,id:args.id},result);
   if(args.refresh||result.truncated||!result.events.length)assessment.reusable=false;
   return {reuse:'fresh',observedAt:new Date().toISOString(),result,assessment};
 }
 const result=await loadTrace(args);
 const tenant=args.platform==='elastic' ? (args.spaceUrl||'https://bms.your-domain.example.com/s/bms') :
   args.platform==='xsiam' ? 'ocb' : qrTenant(args.qradarOrigin);
 const {searchId, ...evidence}=result.result;
 const assessment=compareAssessment({platform:args.platform,tenant,id:args.id},
   [args.minutes??(args.platform==='elastic'?15:60),args.limit??20,evidence]);
 if(evidence.truncated || evidence.hasMore || evidence.state || args.refresh || evidence.events?.length===0)assessment.reusable=false;
 return {...result,assessment};
}

function loadTrace(args){
 const tenant=args.platform==='elastic'?(args.spaceUrl||'https://bms.your-domain.example.com/s/bms').toLowerCase():qrTenant(args.qradarOrigin);
 if(args.platform==='xsiam')return trace(args).then(result=>({reuse:'fresh',observedAt:new Date().toISOString(),result}));
 const key=JSON.stringify([tenant,args.platform,args.id,args.minutes,args.limit,args.refresh,args.browserSource??'cdp']);
 if(inFlight.has(key))return inFlight.get(key);
 const promise=nativeTrace(args,tenant).finally(()=>inFlight.delete(key));
 inFlight.set(key,promise);
 return promise;
}
