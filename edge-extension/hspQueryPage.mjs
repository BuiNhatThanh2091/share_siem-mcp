export async function hspQueryPage({scope,offset,limit,recordId,tenantId,background=false}){
  if(location.origin!=='https://hsp.your-domain.example.com')return {error:'HSP_ORIGIN_CHANGED'};
  if(scope==='dashboard'){
    const visible=node=>node.getClientRects().length>0;
    const headings=Array.from(document.querySelectorAll('main h1,main h2,main h3,[role=heading]'))
      .filter(visible).map(node=>node.innerText.trim().slice(0,160)).filter(Boolean);
    const tables=Array.from(document.querySelectorAll('main table')).filter(visible).slice(0,8)
      .map(table=>({
        columns:Array.from(table.querySelectorAll('thead th'),cell=>cell.innerText.trim()),
        rows:Array.from(table.querySelectorAll('tbody tr')).slice(0,limit)
          .map(row=>Array.from(row.cells,cell=>cell.innerText.trim().slice(0,160)))
      }));
    const links=Array.from(document.querySelectorAll('a[href]')).filter(visible)
      .filter(link=>link.origin===location.origin&&/dashboard|overview|tổng quan/i.test(link.pathname+' '+link.innerText))
      .map(link=>({path:link.pathname,label:link.innerText.trim().slice(0,100)})).slice(0,limit);
    const charts=Array.from(document.querySelectorAll('canvas,.recharts-wrapper,.apexcharts-canvas,.highcharts-container,[data-highcharts-chart],main svg[role=img],main svg[class*="chart" i]'))
      .filter(visible).slice(0,limit).map(node=>node.getAttribute('aria-label')||node.tagName);
    const dashboardRequests=performance.getEntriesByType('resource').filter(entry=>{
      const url=new URL(entry.name);
      return url.origin===location.origin&&/\/dashboards?(\/|$)/i.test(url.pathname)&&['fetch','xmlhttprequest'].includes(entry.initiatorType);
    }).length;
    const dashboardEvidence=Boolean((dashboardRequests||headings.some(h=>/dashboard/i.test(h)))&&
      (tables.length||charts.length||dashboardRequests));
    if(background&&!dashboardEvidence&&document.hidden&&!document.documentElement.dataset.siemNav){
      const buttons=[...document.querySelectorAll('nav button,aside button,[role=navigation] [role=menuitem]')]
        .filter(node=>visible(node)&&!node.closest('form')&&/^(dashboard(s)?|overview|tổng quan)$/i.test((node.getAttribute('aria-label')||node.innerText||'').trim()));
      if(buttons.length===1){
        document.documentElement.dataset.siemNav='1';
        buttons[0].click();
      }
    }
    return {scope,source:'rendered dashboard',path:location.pathname,dashboardEvidence,
      dashboardRequests,charts,headings:headings.slice(0,limit),tables,links};
  }
  const paths={
    alerts_api:/^\/api\/[\w-]+\/alerts\/backlog$/,
    cases_api:/^\/api\/[\w-]+\/cases\/backlog$/,
    alert_stats:/^\/api\/[\w-]+\/alerts\/stats$/,
    alert_detail:/^\/api\/[\w-]+\/alerts\/[\w-]+$/,
    case_alerts:/^\/api\/[\w-]+\/cases\/[\w-]+\/alerts$/
  };
  const pattern=paths[scope];
  if(!pattern)return {error:'HSP_SCOPE_INVALID'};
  const resources=performance.getEntriesByType('resource').slice().reverse();
  let url=resources.filter(e=>['fetch','xmlhttprequest'].includes(e.initiatorType))
    .map(e=>new URL(e.name)).find(u=>{
      if(u.origin!==location.origin||!pattern.test(u.pathname))return false;
      if(tenantId&&u.searchParams.get('tenant_id')!==tenantId)return false;
      if(scope==='alert_detail')return u.searchParams.get('alert_id')===recordId&&u.searchParams.has('tenant_id');
      if(scope==='case_alerts')return u.pathname.split('/').at(-2)===recordId;
      return true;
    });
  if(!url&&scope==='alert_detail'&&tenantId&&recordId){
    const template=resources.filter(e=>['fetch','xmlhttprequest'].includes(e.initiatorType))
      .map(e=>new URL(e.name)).find(u=>u.origin===location.origin&&pattern.test(u.pathname)&&
        u.searchParams.has('alert_id')&&u.searchParams.get('tenant_id')===tenantId);
    if(template){
      url=new URL(template.pathname,location.origin);
      url.searchParams.set('alert_id',recordId);
      url.searchParams.set('tenant_id',tenantId);
    }
  }
  if(!url)return {error:'HSP_REQUEST_NOT_OBSERVED'};
  const params=url.searchParams;
  // Keep the UI's filters intact on the observed, same-origin read endpoint.
  // Credential-like query parameters must never be replayed or returned.
  if([...params.keys()].some(key=>/token|secret|password|authorization|cookie|signature|credential|api[_-]?key/i.test(key)))
    return {error:'HSP_UNSAFE_QUERY'};
  if(['alerts_api','cases_api'].includes(scope)){
    if(offset!==undefined)params.set('from',String(offset));
    params.set('limit',String(limit));
  }
  try{
  const read=target=>fetch(target,{redirect:'error',signal:AbortSignal.timeout(3500)});
    let response=await read(url);
    if(!response.ok)return {error:'HSP_HTTP_'+response.status};
    let body=await response.json();
    if(body.error||body.success===false)return {error:'HSP_API_FAILED'};
    let payload=body.payload??body.data??body;
    const list=value=>Array.isArray(value)?value:value?.items??value?.rows??value?.results??value?.alerts??value?.cases??value?.data;
    const meta={scope,source:'latest observed request',filterNames:[...new Set(params.keys())]};
    if(scope==='alert_stats'){
      const counts=Object.fromEntries(Object.entries(payload).filter(([key,val])=>/^[a-z_]+$/i.test(key)&&Number.isFinite(val)));
      return Object.keys(counts).length?{...meta,counts}:{error:'HSP_STATS_FORMAT_UNKNOWN'};
    }
    const fields=['id','alert_id','case_id','title','name','severity','status','alert_status','case_status','created_at','tenant_id','assignee','breach_at'];
    const project=(row,keys)=>Object.fromEntries(keys.filter(key=>['string','number'].includes(typeof row?.[key])).map(key=>[key,row[key]]));
    if(scope==='alert_detail'){
      const item=payload.alert??payload;
      if(String(item.alert_id??item.id)!==recordId)return {error:'HSP_ALERT_ID_MISMATCH'};
      if(item.tenant_id!=null&&String(item.tenant_id)!==params.get('tenant_id'))return {error:'HSP_TENANT_MISMATCH'};
      return {...meta,record:project(item,[...fields,'description','source','reference','updated_at'])};
    }
    const rows=list(payload);
    if(!Array.isArray(rows))return {error:'HSP_LIST_FORMAT_UNKNOWN'};
    const selected=rows.slice(0,limit).map(row=>project(row,fields));
    if(selected.some(row=>!Object.keys(row).length))return {error:'HSP_ROW_FORMAT_UNKNOWN'};
    const total=body.meta?.total??payload.total??body.total;
    return {...meta,from:params.get('from'),total:Number.isSafeInteger(total)?total:null,
      rows:selected};
  }catch{return {error:'HSP_API_RESPONSE_UNAVAILABLE'};}
}
