import {qrOpenPage} from '../edge-extension/qr-open.mjs';
import {remote} from './remote.mjs';

// AEON Web returns HTML even for the background OffenseList request.
async function readPage(tab,number,searchId,includeClosed){
  return tab.evaluate(qrOpenPage,{origin:new URL(tab.url()).origin,number,searchId,includeClosed});
}

export function parseOffenseRow(row,origin){
  const {rowId,values,attributes,labels}=row;
  if(!attributes)throw Error('QR_WEB_RELOAD_EXTENSION_REQUIRED');
  if(!/^\d+$/.test(rowId)||!values.includes(rowId))throw Error('QR_WEB_ROW_ID_INVALID');
  if(!/^\d{13}$/.test(attributes.starttimeabs))throw Error('QR_WEB_ROW_START_TIME_INVALID');
  const states=[attributes.status,attributes.offensestatus,...labels].filter(Boolean);
  const closed=states.some(value=>/^(?:offense\s+)?closed(?:\s+offense)?$/i.test(value.trim()));
  const closeTime=attributes.closetimeabs??attributes.closedtimeabs;
  const close_time=/^\d{13}$/.test(closeTime)?Number(closeTime):undefined;
  let status='UNKNOWN';
  // VDSC rows observed only when the Closed exclusion was lifted.
  const vdscClosed=origin==='https://qradar-vdsc.your-domain.example.com' &&
    attributes.archived==='0' && attributes.dismissedcode==='2' && !states.length;
  if(closed||close_time||attributes.closed==='1')status='CLOSED';
  else if(vdscClosed)status='CLOSED';
  else if(attributes.archived==='0'&&attributes.dismissedcode==='0')status='OPEN';
  const idIndex=values.indexOf(rowId);
  const count=values[idIndex+10]?.replaceAll(',','');
  return {id:Number(rowId),status,start_time:Number(attributes.starttimeabs),close_time,
    domain:values[idIndex+1],description:values[idIndex+2],offense_source:values[idIndex+4],
    event_count:/^\d+$/.test(count)?Number(count):undefined,
    ...(status==='UNKNOWN'?{statusEvidence:{attributes,labels}}:{})};
}

export async function collectOpen(fetchPage,from,to,timeField='start_time'){
  const start=Date.parse(from),end=Date.parse(to);
  if(!(start<end))throw Error('QRADAR_TIME_RANGE_REQUIRED');
  const seen=new Set(),offenses=[],unverified=[];
  let previous=Infinity,total,searchId;
  for(let i=1;;i++){
    const page=await fetchPage(i,searchId);
    if(page.error)throw Error(page.error);
    total??=page.total;
    searchId??=page.searchId;
    if(total!==page.total)throw Error('QR_WEB_LIST_CHANGED');
    for(const row of page.rows){
      if(row.start_time>previous||seen.has(row.id))throw Error('QR_WEB_LIST_CHANGED');
      previous=row.start_time;
      seen.add(row.id);
      if(timeField==='close_time'&&row.status!=='OPEN'&&!Number.isFinite(row.close_time)){
        unverified.push(row);
        continue;
      }
      if(row[timeField]>=start&&row[timeField]<end)offenses.push(row);
    }
    if((timeField==='start_time'&&previous<start)||seen.size===total)return {offenses,pagesRead:i,unverified};
    if(!page.rows.length||seen.size>total)throw Error('QR_WEB_RANGE_MISMATCH');
  }
}

export async function webOpenInventory(call,{from,to,cursor=0,limit=50,status='open',timeField='start_time'}){
  const includeClosed=status==='closed';
  const key=JSON.stringify([from,to,status,timeField]);
  if(call.openSnapshot?.key!==key||cursor===0){
    const client=(call.qrTab||call.qrOpenPage)?null:await remote('qr');
    try{
      const tab=call.qrTab??client?.tab;
      const fetchPage=call.qrOpenPage??((n,id,closed)=>readPage(tab,n,id,closed));
      const snapshot=await collectOpen(async(n,id)=>{
        const page=await fetchPage(n,id,includeClosed);
        if(page.error)throw Error(page.error);
        const origin=call.qrOrigin??(tab?.url?new URL(tab.url()).origin:undefined);
        const rows=page.rows.map(row=>row.rowId!==undefined?parseOffenseRow(row,origin):row);
        return {...page,rows};
      },from,to,timeField);
      snapshot.unverified.push(...snapshot.offenses.filter(row=>row.status==='UNKNOWN'));
      snapshot.offenses=snapshot.offenses.filter(row=>row.status===status.toUpperCase());
      call.openSnapshot={key,...snapshot};
    }finally{await client?.close()}
  }
  const {offenses,pagesRead,unverified}=call.openSnapshot;
  const next=cursor+limit,more=next<offenses.length;
  return {source:'QRadar Web /console/do/sem/offensesearch',fallback:call.qrOpenPage?undefined:'REST_403',pagesRead,
    from,to,status,timeField,cursor,total:offenses.length,
    offenses:offenses.slice(cursor,next),more,nextCursor:more?next:null,rangeVerified:!unverified.length,
    excluded:unverified.length,partial:unverified.length>0,
    unverified:unverified.slice(0,5).map(({id,start_time,statusEvidence})=>({id,start_time,statusEvidence}))};
}
