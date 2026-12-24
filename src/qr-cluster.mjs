import {timeGroups} from './time-groups.mjs';
import {connect} from './adapters.mjs';
import {ariel} from './ariel.mjs';
import {remote} from './remote.mjs';
import {hash,save} from './journal.mjs';
import {compareAssessment} from './assessment.mjs';
import {diagnostic} from './edge.mjs';

async function bounded(operation,ms) {
  let timer;
  try {
    const timeout=new Promise((_,reject)=>{
      timer=setTimeout(()=>reject(Error('QR_CLUSTER_TIMEOUT')),ms);
    });
    return await Promise.race([operation,timeout]);
  } finally { clearTimeout(timer); }
}

async function aggregate(w,members,refresh,stats) {
  const end=Math.max(...members.map(m=>m.sample.endTime))+60000;
  const start=Math.min(...members.map(m=>m.sample.endTime))-w.minutes*60000;
  const ids=members.map(m=>m.row.id).sort();
  const predicate=ids.map(id=>'INOFFENSE('+id+')').join(' OR ');
  const limit=Math.min(99,w.eventLimit);
  const query=[
    'SELECT qid, QIDNAME(qid) AS event_name, sourceip, destinationip, destinationport,',
    'LOGSOURCENAME(logsourceid) AS log_source, SUM(eventcount) AS event_count,',
    'MIN(starttime) AS first_seen, MAX(starttime) AS last_seen FROM events WHERE ('+predicate+')',
    'GROUP BY qid, sourceip, destinationip, destinationport, logsourceid',
    'ORDER BY event_count DESC LIMIT '+(limit+1)+' START '+start+' STOP '+end
  ].join(' ');
  stats.contextQueries++;
  const result=await bounded(ariel({query,limit:limit+1,browserSource:w.browserSource,qradarOrigin:w.qradarOrigin}),75000);
  if(!result.rows?.length)throw Error('QR_CLUSTER_EMPTY');
  const data={ids,start,end,query,rows:result.rows.slice(0,limit),
    truncated:result.truncated||result.rows.length>limit};

  return data;
}

export async function qrClusterTrace(w,queue,refresh,checkpoint) {
  const stats=w.clusterStats={originalQueries:0,contextQueries:0,cacheHits:0,sharedRows:0,failedQueries:0,individualFallbacks:0};
  const groups=new Map();
  for(const row of queue) {
    if(!row.rule||!row.source||row.domain==null||!Number.isFinite(Number(row.time)))continue;
    if(!/^[1-9]\d*$/.test(row.id)||!Number.isSafeInteger(Number(row.id)))continue;
    const key=hash([row.domain,row.rule,row.source]);
    if(!groups.has(key))groups.set(key,[]);
    groups.get(key).push(row);
  }
  const candidates=[...groups.values()].flatMap(rows=>timeGroups(rows,r=>Number(r.time),w.groupMinutes??w.minutes)).filter(rows=>rows.length>1);
  if(!candidates.length)return;
  const client=await bounded(w.browserSource==='edge_extension'?connect('qr',undefined,w.browserSource,w.qradarOrigin):remote('qr'),30000);
  try {
    for(const rows of candidates) {
      const samples=[];
      for(let i=0;i<rows.length;i+=w.concurrency) {
        const batch=rows.slice(i,i+w.concurrency);
        const results=await Promise.allSettled(batch.map(row=>
          bounded(client.recentEvents(Number(row.id),w.eventLimit),45000)));
        stats.originalQueries+=batch.length;
        for(const [n,result] of results.entries()) {
          const sample=result.value;
          if(!sample?.events?.length||!Number.isSafeInteger(sample.endTime)){
            stats.failedQueries++;
            continue;
          }
          samples.push({row:batch[n],sample});
        }
      }
      for(const entries of timeGroups(samples,m=>m.sample.endTime,Math.min(w.minutes,w.groupMinutes??w.minutes))) {
        const batches=[];
        const batchSize=w.batchSize??20;
        for(let i=0;i<entries.length;i+=batchSize)batches.push({members:entries.slice(i,i+batchSize)});
        for(const {members} of batches) {
          if(members.length<2)continue;
          let context;
          try { context=await aggregate(w,members,refresh,stats); }
          catch(error) {
            stats.failedQueries++;
            w.clusterFallback=diagnostic(error);
            continue;
          }
          if(context.truncated && members.length>=4){
            const middle=Math.floor(members.length/2);
            batches.push({members:members.slice(0,middle)},{members:members.slice(middle)});
            stats.splitQueries=(stats.splitQueries??0)+1;
            continue;
          }
          if(context.truncated)continue;
          stats.sharedRows+=members.length-1;
          const {cached,...shared}=context;
          const behaviorId=hash([w.tenant,shared.query]).slice(0,20);
          for(const {row,sample} of members) {
            // The union has no per-offense membership column. Keep it separate.
            const events=sample.events.slice(0,w.eventLimit);
            const evidence={source:'QRadar Last Events + shared Ariel aggregate',
              offense:{id:sample.id,summary:sample.summary,endTime:sample.endTime},events,shared};
            const assessment=compareAssessment({platform:'qradar',tenant:w.tenant,id:row.id},evidence);
            const contextSampled=!Number.isFinite(row.eventCount)||row.eventCount>events.length||!!sample.truncated;
            if(contextSampled||row.eventCount!==events.length||String(sample.id)!==String(row.id)){
              row.warning='QR_MEMBERSHIP_REQUIRES_INDIVIDUAL';
              continue; // leave pending for the per-offense worker
            }
            const truncated=sample.events.length>events.length;
            const reuse=!refresh&&!contextSampled&&!truncated&&assessment.reusable;
            save(['siem-evidence',w.id,row.id],evidence);
            delete row.warning;
            delete row.report;
            Object.assign(row,{behaviorId,sharedContext:true,contextReused:!!cached,
              contextSampled,contextTotal:row.eventCount,original:false,count:events.length,sourceIndex:evidence.source,truncated,
              version:assessment.evidenceVersion,state:reuse?'reused':'review'});
            if(reuse)row.report=assessment.previous.report;
          }
          checkpoint();
        }
      }
    }
  } finally {await client.close();}
}
