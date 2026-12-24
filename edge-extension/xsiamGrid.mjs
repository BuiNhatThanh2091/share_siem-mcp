export async function xsiamGrid({fullScan=false,maxRows=2000,maxSteps=120}={}) {
 const keepField=/^(alert_name|alert_description|source_insert_ts|event_timestamp|detection_timestamp|matching_service_rule_id|rule_id|agent_hostname|host_name|agent_id|user_name|actor_effective_username|causality_id|actor_process_causality_id|source|product|alert_source|last_modified_ts|updated_at|modification_time|status|severity|event_count)$/;
 function readState(){
  const text=document.body.innerText;
  const m=text.match(/([\d,]+)(?: out of [\d,]+)? results/i);
  const total=m?Number(m[1].replaceAll(',','')):null;
  const begin=text.indexOf('Observation Time'),end=text.indexOf('Basic Mode',begin);
  const filter=begin>=0&&end>begin?text.slice(begin,end):null;
  const agRows=[...document.querySelectorAll('.ag-center-cols-container .ag-row')];
  let foundAgKey=false,nodeCount=null,hasIssueId=null,sampleKeys=null,rows=null;
  for(const el of agRows){
   const agKey=Object.keys(el).find(k=>k.startsWith('__AG_'));
   if(agKey)foundAgKey=true;
   const ctrl=agKey?el[agKey]?.renderedRow:null;
   const nodes=ctrl?.rowNode?.parent?.childrenAfterSort;
   if(!nodes?.length)continue;
   nodeCount=nodes.length;
   const extracted=nodes.map(n=>n.data).filter(Boolean).map(d=>({issueId:d.alert_id??d.issue_id??d.internal_id,
    data:Object.fromEntries(Object.entries(d).filter(([k])=>keepField.test(k)))}));
   hasIssueId=extracted.every(r=>r.issueId!=null);
   if(nodes[0]?.data)sampleKeys=Object.keys(nodes[0].data).filter(k=>/id|alert|issue|time|host/i.test(k)).slice(0,12);
   if(hasIssueId&&extracted.length){rows=extracted;break;}
  }
  return {total,filter,rows:rows??(total===0?[]:null),diagnostic:{path:location.pathname,agRowCount:agRows.length,foundAgKey,nodeCount,total,hasIssueId,sampleKeys}};
 }

 function findScrollers(){
  const explicit=['.ag-body-vertical-scroll-viewport','.ag-body-viewport','.ag-center-cols-viewport']
   .map(s=>document.querySelector(s))
   .filter(e=>e&&e.clientHeight>0&&e.scrollHeight>e.clientHeight+2);
  if(explicit.length)return explicit.sort((a,b)=>b.scrollHeight-a.scrollHeight);
  return [...document.querySelectorAll('div,section,main,[role="grid"]')]
   .filter(e=>e.clientHeight>0&&e.scrollHeight>e.clientHeight+2&&/(auto|scroll)/.test(getComputedStyle(e).overflowY))
   .sort((a,b)=>b.scrollHeight-a.scrollHeight);
 }

 const initial=readState();
 if(!initial.rows)return {...initial,rows:null};
 if(!fullScan||initial.total==null||initial.rows.length>=initial.total){
  if(initial.total!=null&&initial.rows.length===initial.total)return {total:initial.total,filter:initial.filter,rows:initial.rows};
  return {...initial,partial:true};
 }

 const scrollers=findScrollers();
 const scroller=scrollers[0]??null;
 const collected=new Map(initial.rows.map(r=>[String(r.issueId),r]));
 const startTop=scroller?.scrollTop??0;
 const deadline=Date.now()+50000;
 let after=initial,stalled=0,steps=0;
 try{
  if(scroller){scroller.scrollTop=0;scroller.dispatchEvent(new Event('scroll'));}
  while(scroller&&steps<maxSteps&&Date.now()<deadline&&collected.size<Math.min(initial.total,maxRows)){
   steps++;
   const beforeSize=collected.size;
   const beforeTop=scroller.scrollTop;
   const stepSize=Math.max(250,scroller.clientHeight*0.85);
   scroller.scrollTop=Math.min(scroller.scrollHeight,scroller.scrollTop+stepSize);
   scroller.dispatchEvent(new Event('scroll'));
   await new Promise(resolve=>setTimeout(resolve,300));
   after=readState();
   if(after.filter!==initial.filter)break;
   for(const row of after.rows??[])collected.set(String(row.issueId),row);
   const atEnd=scroller.scrollTop+scroller.clientHeight>=scroller.scrollHeight-4;
   if(collected.size>beforeSize||scroller.scrollTop>beforeTop)stalled=0;
   else if(atEnd){
    await new Promise(resolve=>setTimeout(resolve,500));
    after=readState();
    for(const row of after.rows??[])collected.set(String(row.issueId),row);
    if(collected.size>beforeSize)stalled=0;
    else if(++stalled>=6)break;
   } else if(++stalled>=6)break;
   if(after.total!=null&&collected.size>=after.total)break;
  }
 }finally{
  if(scroller){scroller.scrollTop=startTop;scroller.dispatchEvent(new Event('scroll'));}
 }
 const rows=[...collected.values()];
 const filterChanged=after.filter!==initial.filter;
 const totalChanged=after.total!=null&&initial.total!=null&&after.total!==initial.total;
 const complete=!filterChanged&&!totalChanged&&after.total!=null&&rows.length>=after.total;
 return {
  total:after.total??initial.total,
  filter:initial.filter,
  rows,
  partial:!complete,
  filterChanged,
  totalChanged,
  scrollSteps:steps,
  ...(complete?{}:{diagnostic:{
   ...after.diagnostic,
   collected:rows.length,
   initialTotal:initial.total,
   afterTotal:after.total,
   filterChanged,
   totalChanged,
   steps,
   scroller:scroller?{cls:String(scroller.className||'').slice(0,80),scrollHeight:scroller.scrollHeight,clientHeight:scroller.clientHeight,scrollTop:scroller.scrollTop}:null,
   scrollerCount:scrollers.length
  }})
 };
}
