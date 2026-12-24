import {dimension} from './behavior-chains.mjs';
import {search,eventIndex,eventFields,originalsById} from './adapters.mjs';
import {hash,read,save} from './journal.mjs';
import {compareAssessment} from './assessment.mjs';

const value = (source,key) => source[key] ?? key.split('.').reduce((obj,k)=>obj?.[k],source);
const pivots = ['host.name','user.name','source.ip','destination.ip','destination.port',
  'cliIP','reqHost','sophos_central.event.type'];

function termsFor(source) {
  return pivots.flatMap(key => {
    const term = value(source,key);
    return typeof term === 'number' || (typeof term === 'string' && term.length)
      ? [{term:{[key]:term}}] : [];
  });
}

function alertSource(row) {
  return {'host.name':row.host,'user.name':row.user,'source.ip':row.source,
    'destination.ip':row.destination,cliIP:row.cliIP,reqHost:row.reqHost,
    'sophos_central.event.type':row.eventType,...row.links};
}

function chainTerms(source){
  const terms=termsFor(source);
  const parent=value(source,'process.parent.entity_id');
  if(typeof parent==='string' && parent){
    terms.push({bool:{should:[{term:{'process.entity_id':parent}},{term:{'process.parent.entity_id':parent}}],minimum_should_match:1}});
  }else{
    for(const key of ['process.parent.name','process.name','url.domain','http.request.method']){
      const v=value(source,key);
      if(typeof v==='string' && v)terms.push({term:{[key]:v}});
    }
  }
  if(!terms.length)for(const key of ['event.id','http.request.id','sophos_central.event.id']){
    const v=value(source,key);
    if(v)terms.push({term:{[key]:v}});
  }
  return terms;
}

function matchesCandidate(row,doc){
  const source=doc._source;
  return Object.entries(alertSource(row)).every(([key,expected])=>{
    if(expected==null)return true;
    const actual=value(source,key);
    return actual!=null && String(actual)===String(expected);
  });
}

export function behavior(row,source) {
  // Request-specific values stay in each original, never in the shared query key.
  const details = ['event.dataset','event.action','event.code','event.outcome','rule.name',
    'process.name','process.parent.name','process.command_line',
    'file.path','dns.question.name','url.domain','http.request.method','winlog.event_data.TaskName']
    .map(key=>{
      const v=value(source,key);
      if(key==='process.command_line' && typeof v==='string')
        return dimension(key,v)[1];
      return v;
    });
  const terms = termsFor(source);
  if (!terms.length || (!row.rule && !details.some(Boolean))) return row.id;
  return hash([row.rule,eventIndex(row.parent.index),terms,details]).slice(0,20);
}

const fatalError = error => /^(?:LOGIN_REQUIRED|EDGE_EXTENSION_(?:LOGIN_REQUIRED|ELASTIC_API_RELOAD_REQUIRED|SITE_PERMISSION_REQUIRED|PAIRING_REQUIRED))$/.test(error?.message ?? '');
function append(map,key,item) {
  if (!map.has(key)) map.set(key,[]);
  map.get(key).push(item);
}

async function boundedRead(call,path,options) {
  let timer;
  try {
    const timeout=new Promise((_,reject)=>{
      timer=setTimeout(()=>reject(Error('SIEM_TIMEOUT')),95000);
    });
    return await Promise.race([call(path,options),timeout]);
  } finally {
    clearTimeout(timer);
  }
}

export async function clusterTrace(call,w,queue,refresh,store={read,save,compareAssessment},checkpoint=()=>{}) {
  const indices = new Map();
  const query = (path,options)=>boundedRead(call,path,options);
  const groups = new Map();
  const radius = w.minutes * 60000;
  const metrics = w.clusterStats = {originalQueries:0,contextQueries:0,cacheHits:0,sharedRows:0,failedQueries:0,individualFallbacks:0};
  for (const row of queue) {
    if (!row.parent?.id) continue;
    try { append(indices,eventIndex(row.parent.index),row); }
    catch (error) { row.warning=error.message; }
  }
  const batchSize=w.batchSize??100;
  for (const [index,items] of indices) {
    for (let i=0;i<items.length;i+=batchSize) {
      const part = items.slice(i,i+batchSize);
      let docs;
      try {
        metrics.originalQueries++;
        docs = await originalsById(query,index,part.map(row=>row.parent.id),w.spaceUrl);
      } catch (error) {
        if (fatalError(error)) throw error;
        metrics.failedQueries++;
        for (const row of part) row.warning=error.message;
        continue;
      }
      // Threshold rules may reference synthetic IDs. Query all matching instants
      // together, without promoting a timestamp coincidence to an original.
      const unresolved = part.filter(row=>!docs.has(row.parent.id) &&
        Number.isFinite(Date.parse(row.originalTime)));
      const linked=new Map();
      if (unresolved.length) {
        const instants = [...new Set(unresolved.map(row=>Date.parse(row.originalTime)))];
        try {
          metrics.contextQueries++;
          const result = await search(query,index,{size:0,
            aggs:{byAlert:{filters:{filters:unresolved.map(row=>({bool:{filter:[
              {term:{'@timestamp':Date.parse(row.originalTime)}},
              ...Object.entries(alertSource(row)).filter(([,v])=>v!=null).map(([k,v])=>({term:{[k]:v}}))
            ]}}))},aggs:{candidate:{top_hits:{size:1,_source:eventFields}}}}},
            track_total_hits:true,_source:eventFields,query:{terms:{'@timestamp':instants}}},true,w.spaceUrl);
          for(const [n,row] of unresolved.entries()) {
            const time=Date.parse(row.originalTime);
            const bucket=result.aggregations?.byAlert?.buckets?.[n];
            const events=bucket?.candidate?.hits?.hits?.filter(doc=>matchesCandidate(row,doc));
            if(!events?.length)continue;
            const complete=bucket.doc_count===1;
            const hasId=['event.id','http.request.id','sophos_central.event.id'].some(k=>row.links?.[k]);
            if(complete && hasId && events.length===1 && !docs.partial){
              linked.set(row.id,events[0]);
              continue;
            }
            if(termsFor(alertSource(row)).length && !hasId)continue;
            const filter=[{term:{'@timestamp':time}}];
            const truncated=!complete;
            store.save(['siem-evidence',w.id,row.id],{events:events.slice(0,w.eventLimit),index,filter,source:'Elastic timestamp candidates'});
            delete row.report;
            Object.assign(row,{state:'review',original:false,sourceIndex:index,version:null,
              behaviorId:undefined,contextReused:false,sharedContext:unresolved.length>1,
              warning:'TIMESTAMP_ONLY',linkType:'TIMESTAMP_ONLY',contextTotal:bucket.doc_count,contextSampled:!complete,count:Math.min(events.length,w.eventLimit),truncated});
          }
          checkpoint();
        } catch(error) {
          if(fatalError(error))throw error;
          metrics.failedQueries++;
        }
      }
      for (const row of part) {
        if(row.warning==='TIMESTAMP_ONLY' && row.state==='review')continue;
        const original = linked.get(row.id)??docs.get(row.parent.id);
        if (original===null) { row.warning='AMBIGUOUS_EVENT_INDEX'; continue; }
        const time = Date.parse(original?._source?.['@timestamp'] ?? row.originalTime);
        if (!Number.isFinite(time)) continue;
        const source = original?._source ?? alertSource(row);
        const terms = chainTerms(source);
        if (!terms.length) continue;
        const id = behavior(row,source);
        const linkType=linked.has(row.id)?'SOURCE_ID':original?'ANCESTOR':'CONTEXT_ONLY';
        const contextIndex=docs.partial && original?._index ? eventIndex(original._index) : index;
        append(groups,hash([contextIndex,id,terms]),{
          row,original,time,terms,id,linkType,index:contextIndex,partial:docs.partial
        });
      }
    }
  }

  const windows=[];
  const span=Math.min(radius,(w.groupMinutes??w.minutes)*60000);
  for(const members of groups.values()){
    let window, distinct;
    for(const member of members.sort((a,b)=>a.time-b.time)){
      if(!window || member.time-window[0].time>span || (distinct>=batchSize && member.time!==window.at(-1).time)){
        window=[];
        windows.push(window);
        distinct=0;
      }
      if(member.time!==window.at(-1)?.time)distinct++;
      window.push(member);
    }
  }
  for (const group of windows) {
    const {index,id,terms} = group[0];
    const times = group.map(item=>item.time);
    const first=Math.min(...times),last=Math.max(...times);
    const filter = [{range:{'@timestamp':{gte:first-radius,lte:last+radius}}},...terms];
    // Prefer events near the alerts over the last N events at the end of the window.
    const proximity={distance_feature:{field:'@timestamp',origin:new Date((first+last)/2).toISOString(),pivot:'1m'}};
    const windowsByTime=Object.fromEntries([...new Set(times)].map(time=>[String(time),
      {range:{'@timestamp':{gte:time-radius,lte:time+radius}}}]));
    const cache = ['elk-context-v4',w.tenant,index,id,filter,windowsByTime,w.eventLimit];
    let hit = !refresh && w.id && store.read([...cache,w.id]);
    const cached = Boolean(hit && Date.now()-hit.at<300000);
    if (cached) metrics.cacheHits++;
    else {
      try {
        metrics.contextQueries++;
        const data = await search(query,index,{size:w.eventLimit,track_total_hits:true,
          aggs:{perTime:{filters:{filters:windowsByTime},aggs:{
            outcomes:{terms:{field:'event.outcome',size:16,missing:'__missing'},aggs:{example:{top_hits:{size:1,_source:eventFields}}}},
            actions:{terms:{field:'event.action',size:32,order:{_count:'asc'}},aggs:{example:{top_hits:{size:1,_source:eventFields}}}},
            sample:{top_hits:{size:1,_source:eventFields,sort:[{'_score':'desc'}]}}
          }}},
          sort:[{'_score':'desc'},{'@timestamp':'desc'}],_source:eventFields,
          query:{bool:{filter,should:[proximity],minimum_should_match:0}}},true,w.spaceUrl);
        hit = {events:data.hits,buckets:data.aggregations?.perTime?.buckets,total:data.total?.value??data.total,at:Date.now()};
        if(w.id)store.save([...cache,w.id],hit);
      } catch (error) {
        if (fatalError(error)) throw error;
        metrics.failedQueries++;
        // Keep verified originals even when the common context query fails.
        hit={events:[],total:0,error:error.message};
      }
    }
    if(!hit.error)metrics.sharedRows+=group.length-1;
    for (const {row,original,time,partial,linkType} of group) {
      const events = hit.events.filter(event=>Math.abs(Date.parse(event._source['@timestamp'])-time)<=radius);
      const bucket=hit.buckets?.[String(time)];
      const sample=bucket?.sample?.hits?.hits?.[0];
      if(!events.length && sample)events.push(sample);
      for(const kind of ['outcomes','actions']){
        const buckets=bucket?.[kind]?.buckets;
        if(!buckets)continue;
        row[kind]=buckets.map(b=>[b.key,b.doc_count]);
        for(const b of buckets){
          const e=b.example?.hits?.hits?.[0];
          if(e?._id&&!events.some(x=>x._id===e._id&&x._index===e._index))events.push(e);
        }
      }
      if (!original && !events.length) {
        if(hit.error)row.warning=hit.error;
        continue;
      }
      const contextTotal=bucket?.doc_count??hit.total;
      const contextSampled=contextTotal>events.length;
      const truncated=Boolean(partial || hit.error || (contextSampled && !events.length));
      const coverage={contextTotal,contextSampled,linkType};
      const assessment = store.compareAssessment({platform:'elastic',tenant:w.tenant,id:row.id},{original,events,filter,coverage});
      const reuse = Boolean(original && !hit.error && !refresh && !truncated && !contextSampled && assessment.reusable);
      store.save(['siem-evidence',w.id,row.id],{original,events,index,filter,coverage,
        source:original?'Elastic batched originals + behavior context':'Elastic context only'});
      delete row.report;
      delete row.warning;
      if (!original) row.warning='CONTEXT_ONLY';
      if (partial) row.warning='PARTIAL_EVENT_INDEX';
      if (hit.error) row.warning=hit.error;
      Object.assign(row,{...coverage,behaviorId:id,contextReused:cached,sharedContext:!hit.error && group.length>1,
        original:Boolean(original),count:events.length,sourceIndex:original?._index??index,
        truncated,version:assessment.evidenceVersion,state:reuse?'reused':'review'});
      if (reuse) row.report=assessment.previous.report;
    }
    checkpoint();
  }
}
