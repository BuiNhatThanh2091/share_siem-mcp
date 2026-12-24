import {read,save} from './journal.mjs';
import {eventIndex,eventFields,search} from './adapters.mjs';
import {ariel} from './ariel.mjs';
import {inspect,markVariants,requireReview} from './verification.mjs';

const get=(s,k)=>s?.[k]??k.split('.').reduce((a,b)=>a?.[b],s);
const key=(w,r)=>['siem-evidence',w.id,r.id];
const details=(w,r)=>['siem-check',w.id,r.id];
export function checkData(w,r){const data=read(details(w,r));return data?.ref===r.verification?.ref?data:null}
export function linkedRecords(platform,row,data){
 if(platform==='elastic'){
   const doc=data?.original;
   if(!doc?._source||!doc._id||!row.original||data.remainingParents?.length||
      row.warning==='PARTIAL_EVENT_INDEX')return [];
   const expected=row.parent?.id??data.selectedAncestor;
   if(expected&&doc._id!==expected&&row.linkType!=='SOURCE_ID')return [];
   return [doc];
 }
 const id=data?.offense?.id??data?.id;
 if(String(id)!==row.id||!Array.isArray(data?.events))return [];
 return data.events.filter(e=>e&&typeof e==='object'&&Object.keys(e).length);
}
function windowFilter(t,w){
 const d=w.minutes*60000;
 return {range:{'@timestamp':{gte:t-d,lte:t+d}}};
}
async function query(call,w,index,body){
 let timer;
 try{
   return await Promise.race([search(call,eventIndex(index),body,true,w.spaceUrl),
     new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('TRACE_TIMEOUT')),95000)})]);
 }finally{clearTimeout(timer)}
}

// A cheap child lookup per batch. A common host, user or timestamp is not a process link.
export async function children(call,w,index,part){
 const filters=part.map(({entity,time,host})=>({bool:{filter:[
   windowFilter(time,w),{term:{'process.parent.entity_id':entity}},
   ...(host?[{term:{'host.name':host}}]:[])
 ]}}));
 const result=await query(call,w,index,{size:0,query:{bool:{should:filters,minimum_should_match:1}},
   aggs:{links:{filters:{filters},aggs:{examples:{top_hits:{size:w.eventLimit,_source:eventFields}}}}}});
 const buckets=result.aggregations?.links?.buckets;
 if(!Array.isArray(buckets)||buckets.length!==part.length)throw Error('NO_LINK_COUNTS');
 return buckets.map((b,i)=>{
   const events=b.examples.hits.hits.filter(e=>get(e._source,'process.parent.entity_id')===part[i].entity);
   return {events,total:b.doc_count,partial:b.doc_count!==events.length};
 });
}

async function deepElastic(call,w,item,cache){
 const {index,time,entity,host,source,related}=item;
 const filter=[windowFilter(time,w)];
 if(!Number.isFinite(time))throw Error('TIME_REQUIRED');
 if(host)filter.push({term:{'host.name':host}});
 if(entity){
   const entities=[entity,...(related?.events??[]).map(e=>get(e._source,'process.entity_id')).filter(Boolean)];
   filter.push({bool:{should:['process.entity_id','process.parent.entity_id'].map(k=>({terms:{[k]:entities}})),minimum_should_match:1}});
 }else{
   const keys=['source.ip','cliIP','http.request.id','trace.id','process.parent.entity_id','user.name'];
   const pivot=keys.find(k=>get(source,k));
   if(!pivot)throw Error('PIVOT_REQUIRED');
   filter.push({term:{[pivot]:get(source,pivot)}});
 }
 const body={size:w.eventLimit,track_total_hits:true,query:{bool:{filter}},_source:eventFields,sort:[{'@timestamp':'asc'}]};
 const key=JSON.stringify([index,body]);
 if(!cache.has(key))cache.set(key,query(call,w,index,body));
 const hit=await cache.get(key);
 return {index,filter,events:hit.hits,total:hit.total?.value??hit.total};
}
async function deepQR(w,item){
 const {id}=item.row;
 if(!/^[1-9]\d*$/.test(id)||!Number.isSafeInteger(item.time))throw Error('OFFENSE_REQUIRED');
 const query='SELECT starttime, QIDNAME(qid) AS event_name, sourceip, destinationip, destinationport, username, UTF8(payload) AS payload FROM events WHERE INOFFENSE('+id+') ORDER BY starttime DESC LIMIT '+(w.eventLimit+1)+' START '+(item.time-w.minutes*60000)+' STOP '+(item.time+60000);
 let timer,data;
 try{
   data=await Promise.race([ariel({query,limit:w.eventLimit+1,browserSource:w.browserSource,qradarOrigin:w.qradarOrigin}),
     new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('QR_DEEP_TIMEOUT')),75000)})]);
 }finally{clearTimeout(timer)}
 return {query,events:data.rows.slice(0,w.eventLimit),total:Math.max(data.total??0,data.rows.length),partial:data.truncated};
}

export async function verifySiem(w,rows,open,store={read,save},qr=deepQR){
 const elk=w.platform==='elastic',groups=new Map(),all=[],cache=new Map();
 for(const row of rows){
   const data=row.state==='missing'?null:store.read(key(w,row));
   const records=linkedRecords(w.platform,row,data);
   const source=records[0]?._source;
   const item={row,records,source,entity:get(source,'process.entity_id'),host:get(source,'host.name'),
     time:elk?Date.parse(source?.['@timestamp']):data?.offense?.endTime??data?.endTime??data?.end,
     index:data?.index??row.sourceIndex};
   all.push(item);
   if(item.entity&&!Number.isFinite(item.time))item.related={partial:true,error:'TIME_REQUIRED'};
   if(elk&&item.entity&&Number.isFinite(item.time)){
     if(!groups.has(item.index))groups.set(item.index,[]);
     groups.get(item.index).push(item);
   }
 }
 function assess(item){
   const {row,records,related}=item;
   row.verification=inspect(row.id,[...records,...(related?.events??[])],[w.tenant,w.platform,row.id],
     !!(row.truncated||row.contextSampled||row.warning||related?.partial),related,w.requiredFields);
   if(related)row.verification.childCount=related.total;
   if(related?.error)row.verification.childError=related.error;
   if(related?.partial)row.verification.childIncomplete=true;
 }
 async function verify(call){
   for(const [index,list] of groups){
     const size=w.batchSize??100;
     for(let i=0;i<list.length;i+=size){
       const part=list.slice(i,i+size);
       try{
         const results=await children(call,w,index,part);
         part.forEach((item,n)=>item.related=results[n]);
       }catch{for(const item of part)item.related={partial:true,error:'CHILD_LOOKUP_FAILED'}}
     }
   }
   for(const item of all){
     assess(item);
     const {row,related}=item,v=row.verification;
     let deep;
     if(v.signals.length){
       try{
         deep=elk?await deepElastic(call,w,item,cache):await qr(w,item);
         v.deep=!deep.events.length?'empty':deep.partial||deep.events.length!==deep.total?'partial':'complete';
       }catch{v.deep='failed'}
     }
     if(related||v.deep)store.save(details(w,row),{ref:v.ref,related,deep});
   }
 }
 if(elk&&(groups.size||all.some(i=>inspect(i.row.id,i.records,w.id).signals.length))){
   try{await open(verify)}
   catch{
     for(const item of all){
       if(item.entity)item.related={partial:true,error:'CHILD_LOOKUP_FAILED'};
       assess(item);
       if(item.row.verification.signals.length)item.row.verification.deep='failed';
     }
   }
 }else await verify(null);
 for(const i of w.items){
   if(i.host&&i.verification?.linked&&i.verification.parts)i.verification.parts.inventoryHost=String(i.host).toLowerCase();
 }
 markVariants(w.items,i=>JSON.stringify([i.rule??i.clusterId??i.id,i.domain]));
 for(const row of w.items)requireReview(row);
}
