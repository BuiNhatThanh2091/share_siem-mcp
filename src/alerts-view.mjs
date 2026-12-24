import {randomUUID,createHash} from 'node:crypto';

export function timedUrl(raw,from,to,status){
  const u=new URL(raw);
  const range="timerange:(from:'"+new Date(from).toISOString()+"',kind:absolute,to:'"+new Date(to).toISOString()+"')";
  const old=u.searchParams.get('timerange');
  if(old && !/global:\(.*?timerange:\([^()]*\)/.test(old))throw Error('ELASTIC_TIMERANGE_FORMAT');
  u.searchParams.set('timerange',old
    ?old.replace(/(global:\(.*?)(timerange:\([^()]*\))/, '$1'+range)
    :'(global:(linkTo:!(),'+range+'),timeline:(linkTo:!(),'+range+'))');
  if(status && status!=='view'){
    const filters=u.searchParams.get('pageFilters')||'';
    const re=/\([^()]*kibana\.alert\.workflow_status[^()]*selected_?[Oo]ptions:!\([^()]*\)[^()]*\)/;
    if(!re.test(filters))throw Error('ELASTIC_STATUS_CONTROL_MISSING');
    u.searchParams.set('pageFilters',filters.replace(re,x=>x.replace('exclude:!t','exclude:!f')
      .replace(/(selected_?[Oo]ptions:!)\([^()]*\)/,'$1('+(status==='all'?'':status)+')')));
  }
  return u.href;
}

// Use Kibana's own KQL compiler and table filters, including exclusions invisible in the URL.
export async function alertsTabs(tab,space){
  const ctx=tab.context();
  const pages=ctx.pages().filter(p=>new URL(p.url()).origin+new URL(p.url()).pathname===space+'/app/security/alerts'
    && !p.url().includes('siemInventory='));
  const entries=await Promise.all(pages.map(async p=>({url:p.url(),visible:await p.evaluate(()=>document.visibilityState==='visible').catch(()=>false)})));
  return describeAlertsTabs(entries);
}
export function describeAlertsTabs(entries){
  const urls=[...new Set(entries.map(entry=>entry.url))];
  return urls.map((url,i)=>{
    const params=new URL(url).searchParams;
    return {alertsTab:i,url,visible:entries.some(entry=>entry.visible&&entry.url===url),
      filters:params.get('pageFilters'),query:params.get('query'),time:params.get('timerange')};
  });
}
export function capturedRange(q){
  const filters=q?.bool?.filter?.bool?.filter??q?.bool?.filter;
  const range=[filters].flat().map(f=>f?.range?.['@timestamp']).filter(Boolean).at(-1);
  if(range&&Date.parse(range.gte)<Date.parse(range.lte??range.lt))return {from:range.gte,to:range.lte??range.lt};
}
export async function alertsView(tab,space,args){
  const ctx=tab.context();
  const tabs=await alertsTabs(tab,space);
  const active=tabs.filter(t=>t.visible);
  const selected=args.alertsTab??active[0]?.alertsTab??0;
  const source=tabs[selected]?.url;
  if(!source)throw Error('ELASTIC_ALERTS_TAB_REQUIRED');
  const url=new URL(timedUrl(source,args.from,args.to,args.status));
  if(args.inheritTime){
    const original=new URL(source).searchParams.get('timerange');
    if(original)url.searchParams.set('timerange',original);
    else url.searchParams.delete('timerange');
  }
  const token=randomUUID();
  url.searchParams.set('siemInventory',token);
  const cdp=await ctx.browser().newBrowserCDPSession();
  let targetId;
  try{
    const marker='about:blank#'+token;
    const ready=ctx.waitForEvent('page',{predicate:p=>p.url()===marker,timeout:10000});
    ({targetId}=await cdp.send('Target.createTarget',{url:marker,background:true}));
    const page=await ready;
    let query,runtime,from,to;
    const done=page.waitForRequest(r=>{
      if(!r.url().startsWith(space+'/internal/bsearch')||r.method()!=='POST')return false;
      let batch;
      try{batch=r.postDataJSON().batch}catch{return false}
      for(const {request:req} of batch??[]){
        if(!req?.pagination||!req.ruleTypeIds?.some(x=>x.startsWith('siem.')))continue;
        const q=req.params?.query??req.query??req.params?.body?.query;
        const data=JSON.stringify(q??{});
        if(args.inheritTime){
          const bounds=capturedRange(q);
          if(!bounds)continue;
          ({from,to}=bounds);
        }else if(!data.includes(new Date(args.from).toISOString())||!data.includes(new Date(args.to).toISOString()))continue;
        query=q;
        runtime=req.runtimeMappings;
        return true;
      }
      return false;
    },{timeout:60000}).catch(()=>null);
    await page.goto(url.href,{waitUntil:'domcontentloaded',timeout:45000});
    if(!await done)throw Error('ELASTIC_ALERTS_QUERY_NOT_CAPTURED');
    const count=await page.waitForFunction(()=>{
      const body=document.body.innerText;
      const m=body.match(/([\d,]+)\s+alerts\s+Alerts by name/i)??body.match(/Showing\s+([\d,]+)\s+alerts/i);
      return m?{n:Number(m[1].replaceAll(',',''))}:null;
    },null,{timeout:15000}).then(h=>h.jsonValue()).catch(()=>null);
    return {query,runtime,from,to,uiTotal:count?.n,tab:selected,tabs:tabs.length,ambiguous:tabs.length>1&&active.length!==1&&args.alertsTab==null,
      fingerprint:createHash('sha256').update(JSON.stringify(query)).digest('hex').slice(0,16),
      excludesBuildingBlocks:JSON.stringify(query).includes('kibana.alert.building_block_type')};
  }finally{
    if(targetId)await cdp.send('Target.closeTarget',{targetId}).catch(()=>{});
    await cdp.detach().catch(()=>{});
  }
}
