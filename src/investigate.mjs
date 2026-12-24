import {persistentTrace} from './history.mjs';
import {trace} from './trace.mjs';
import {csTrace} from './crowdstrike.mjs';
import {xql} from './ocb.mjs';
import {spaces} from './remote.mjs';
import {runAuthenticated} from './login-flow.mjs';

import {connect,elastic,languageSearch,eventParents} from './adapters.mjs';

export function routeFor(customer,a,available){
 const ref=String(a.alertId);
 const hint=[a.source,a.type,a.title].join(' ');
 const name=customer.toLowerCase();
 if(/crowdstrike|falcon|:ind:|:ldt:/i.test(hint+' '+ref))return {platform:'crowdstrike',id:ref};
 if(['aeon','vdsc'].includes(name)&&/^\d+$/.test(ref)&&/qradar|offense/i.test(hint))return {platform:'qradar',id:ref};
 if(name==='ocb'&&/^\d+$/.test(ref)&&/xsiam|cortex|issue/i.test(hint))return {platform:'xsiam',id:ref};
 if(/^[a-f0-9]{64}$/i.test(ref)||/elastic|kibana/i.test(hint)){
 const urls=available.filter(u=>new URL(u).pathname==='/s/'+name||u==='https://'+name+'.your-domain.example.com');
 if(urls.length!==1)throw Error('MATCHING_SPACE_REQUIRED');
 return {platform:'elastic',spaceUrl:urls[0],id:ref};
 }
 throw Error('UNVERIFIED_SOURCE_REFERENCE');
}

export async function investigate(customer,a,opts){
 const {browserSource}=opts;
 const ext=browserSource==='edge_extension';
 const auth=ext?(_,__,fn)=>fn():runAuthenticated;
 const route=routeFor(customer,a,await spaces({browserSource}));
 const {platform,id,spaceUrl}=route;
 if(platform==='crowdstrike')return csTrace(customer,id,opts);
 if(platform==='qradar'){
 if(!ext&&customer.toLowerCase()==='vdsc')throw Error('VDSC_EXTENSION_REQUIRED');
 return auth('siem_qradar',{},async()=>{
 const {result}=await persistentTrace({platform,id,browserSource,qradarOrigin:ext?'https://qradar-'+customer.toLowerCase()+'.your-domain.example.com':undefined,minutes:opts.minutes||60,limit:100,refresh:opts.refresh});
 if(String(result.offense?.id)!==id||result.status!=='COMPLETED')throw Error('OFFENSE_NOT_VERIFIED');
 const events=result.rows ?? result.events;
 return {platform,id,source:result.offense.summary || result.offense.description || result.offense,events,query:'INOFFENSE('+id+')',start:result.start,end:result.end,truncated:result.truncated};
 });
 }
 if(platform==='xsiam'){
 const {alert}=await trace({platform,id});
 const t=Number(alert.source_insert_ts||alert.detection_timestamp||alert.event_timestamp);
 if(!Number.isFinite(t)||t<1e12)throw Error('XSIAM_TIME_UNVERIFIED');
 const host=alert.host_name||alert.agent_hostname;
 if(!host||typeof host!=='string')throw Error('XSIAM_HOST_REQUIRED');
 const ms=(opts.minutes||15)*60000;
 const iso=v=>new Date(v).toISOString().replace(/\.\d+Z$/,'Z');
 const timeRange=iso(t-ms)+' to '+iso(t+ms);
 const query=opts.query||'dataset = xdr_data | filter agent_hostname = '+JSON.stringify(host)+' | fields _time, agent_hostname, issue_id, alert_id, actor_process_causality_id, event_type, actor_process_image_name, action_process_image_name, action_remote_ip | limit 100';
 const result=await auth('xsiam_xql',{},()=>xql({query,timeRange,browserSource}));
 if(result.state!=='STATUS_040_OK')throw Error('XQL_INCOMPLETE');
 const events=result.rows.filter(r=>String(r.issue_id??r.alert_id)===id&&
   String(r.agent_hostname||r.host_name).toLowerCase()===host.toLowerCase()&&Math.abs(Number(r._time)-t)<=ms);
 if(!events.length)throw Error('XQL_ID_UNVERIFIED');
 return {platform,id,source:{host,t,name:alert.alert_name,description:alert.alert_description},events,query,timeRange,truncated:result.truncated};
 }
 return auth('siem_elastic',{spaceUrl},async()=>{
 const client=await connect('elk',spaceUrl,browserSource);
 try{
 const minutes=opts.minutes||15;
 const r=await elastic(client.call,{operation:'trace',spaceUrl,id,ancestorId:opts.ancestorId,minutes,limit:100});
 if(r.alert?._id!==id)throw Error('ELASTIC_ALERT_MISMATCH');
 const s=r.alert._source;
 if(r.state==='SELECT_ANCESTOR_ID')return {platform,id,source:s,events:[],state:r.state,parents:r.parents};
 const time=r.timestamp||Date.parse(s['kibana.alert.original_time']||s.kibana?.alert?.original_time||s['@timestamp']);
 const parent=eventParents(s['kibana.alert.ancestors']??s.kibana?.alert?.ancestors).find(x=>x.id===r.selectedAncestor);
 if(parent?.id&&r.original?._id!==parent.id)throw Error('ELASTIC_ORIGINAL_UNVERIFIED');
 let events=r.events,query=r.filter,truncated=!!r.truncated;
 if(r.state==='NO_EVENT_ANCESTOR' && !(opts.query&&opts.viewId)){
   return {platform,id,spaceUrl,source:s,events:[],anchors:[],state:r.state,next:r.next,suggested:r.suggested,dataset:r.dataset,ruleQuery:r.ruleQuery,rule:r.rule};
 }
 if(opts.query&&opts.viewId){
 const range={from:new Date(time-minutes*60000).toISOString(),to:new Date(time+minutes*60000).toISOString()};
 const extra=await languageSearch(client.call,{...range,spaceUrl,lang:'kql',viewId:opts.viewId,query:opts.query,limit:100});
 events=extra.events;query=opts.query;truncated=extra.truncated;
 }
 const get=(o,k)=>o?.[k]??k.split('.').reduce((v,f)=>v?.[f],o);
 const keys=['source.ip','destination.ip','host.name','user.name','process.entity_id','process.parent.entity_id'];
 const fields=keys.map(k=>[k,get(s,k)??get(r.original?._source,k)]).filter(([,v])=>typeof v==='string'&&v.length);
 events=events.filter(e=>e._id!==r.original?._id&&Math.abs(Date.parse(e._source?.['@timestamp'])-time)<=minutes*60000&&fields.some(([k,v])=>get(e._source,k)===v));
 return {platform,id,spaceUrl,source:s,original:r.original,query,events,anchors:fields,truncated:truncated||!!r.remainingParents?.length||!!r.warning};
 }finally{await client.close()}
 });
}

