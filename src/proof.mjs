import {hash} from './journal.mjs';
import {persistentTrace} from './history.mjs';

function mapping(tenant){
 const config=JSON.parse(process.env.SIEM_HSP_SOURCES||'{}');
 return Object.hasOwn(config,tenant)?config[tenant]:null;
}
function validScope(tenant,a){
 const m=mapping(tenant);
 if(!m||m.platform!==a.platform||!process.env.SIEM_ACCOUNT_SCOPE)return false;
 if(a.platform==='crowdstrike')return !!m.cid&&m.customer===a.customer;
 return a.browserSource==='edge_extension'&&(
   a.platform==='elastic'&&!!m.spaceUrl&&m.spaceUrl===a.spaceUrl||
   a.platform==='qradar'&&!!m.qradarOrigin&&m.qradarOrigin===a.qradarOrigin);
}
function handles(tenant,a,result){
 const doc=result.original;
 const events=a.platform==='elastic'?(doc?._id&&doc._source&&result.selectedAncestor===doc._id?[doc]:[]):result.events;
 if(a.platform==='qradar'&&String(result.offense?.id??result.id)!==a.id)throw Error('HSP_SOURCE_UNVERIFIED');
 if(a.platform==='crowdstrike'&&result.id!==a.id)throw Error('HSP_SOURCE_UNVERIFIED');
 if(!validScope(tenant,a)||!events?.length||result.truncated||result.hasMore||result.state||
    result.remainingParents?.length||result.platform!==a.platform||
    (a.platform==='crowdstrike'&&result.cid!==mapping(tenant).cid))throw Error('HSP_SOURCE_UNVERIFIED');
 const evidenceId=hash([process.env.SIEM_ACCOUNT_SCOPE,tenant,mapping(tenant),a.id,a.minutes,a.limit,events]);
 return {evidenceId,eventIds:events.map(event=>hash([evidenceId,event]))};
}
export async function traceWithHandles(a,trace=persistentTrace){
 const tenant=a.hspTenant;
 if(tenant&&!validScope(tenant,a))throw Error('HSP_MAPPING_REQUIRED');
 const out=await trace(a);
 return tenant?{...out,...handles(tenant,a,out.result)}:out;
}
export async function resolveProof(input,snapshot,trace=persistentTrace){
 const findings=[];
 for(const f of input.findings??[]){
   if(!f.proof){
     if(input.action!=='preview')throw Error('HSP_VERIFIED_HANDLE_REQUIRED');
     findings.push(f);continue;
   }
   const m=mapping(input.tenantId);
   const id=snapshot.alerts.rows.find(x=>x.alert_id===f.alertId)?.sourceRef;
   if(!id||!m)throw Error('HSP_MAPPING_REQUIRED');
   const {platform,spaceUrl,qradarOrigin,customer}=m;
   const a={platform,spaceUrl,qradarOrigin,customer,id,hspTenant:input.tenantId,
     browserSource:platform==='crowdstrike'?undefined:'edge_extension',refresh:true,
     minutes:f.proof.minutes,limit:f.proof.limit};
   const out=await traceWithHandles(a,trace);
   const index=out.eventIds.indexOf(f.proof.eventId);
   if(out.evidenceId!==f.proof.evidenceId||index<0||index!==out.eventIds.lastIndexOf(f.proof.eventId))throw Error('HSP_PROOF_CHANGED');
   findings.push({...f,raw:{tenantId:input.tenantId,platform,reference:id,eventIndex:index,events:platform==='elastic'?[out.result.original]:out.result.events}});
 }
 return {...input,findings};
}
