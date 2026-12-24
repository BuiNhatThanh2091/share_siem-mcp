/** Injected into a temporary HSP Cases tab. Only GET requests are issued. */
export async function surveyCases({tenantId, limit=20, offset=0, scope, recordId, tenantHints=[],assignedToMe=false,caseSnapshot=false}) {
  const origin='https://hsp.your-domain.example.com';
  if(location.origin!==origin)return {error:'HSP_ORIGIN_CHANGED'};
  const urls=performance.getEntriesByType('resource').slice().reverse()
    .filter(e=>['fetch','xmlhttprequest'].includes(e.initiatorType))
    .map(e=>new URL(e.name)).filter(u=>u.origin===origin);
  const backlog=urls.find(u=>/^\/api\/[\w-]+\/cases\/backlog$/.test(u.pathname))??
    (caseSnapshot&&urls.find(u=>/^\/api\/[\w-]+\/cases\//.test(u.pathname)));
  if(!backlog)return {error:'HSP_REQUEST_NOT_OBSERVED'};

  const menuTenantIds=new Set();
  const tenantProbe={state:'not_requested'};
  if(assignedToMe&&!tenantId&&typeof document!=='undefined'&&document.hidden){
    const wait=ms=>new Promise(resolve=>setTimeout(resolve,ms));
    const caption=node=>node?.innerText?.trim().replace(/\s+/g,' ')??'';
    const buttons=root=>[...root.querySelectorAll('button')].filter(node=>node.getClientRects().length);
    const triggers=buttons(document).filter(node=>node.getAttribute('aria-haspopup')==='dialog'&&node.hasAttribute('aria-controls')&&!node.closest('nav,aside'));
    const selected=node=>/^all tenants selected$/i.test(caption(node));
    const menu=triggers.find(selected)??triggers.find(node=>node.parentElement?.innerText.includes('Sort:'))??(triggers.length===1?triggers[0]:null);
    tenantProbe.triggers=triggers.length;
    tenantProbe.state='trigger_unresolved';
    if(menu){
      if(!selected(menu)){
        menu.click();
        for(let i=0;i<12;i++){
          await wait(120);
          const dialog=document.getElementById(menu.getAttribute('aria-controls'));
          if(!dialog||!/^tenants\b/i.test(caption(dialog)))continue;
          const selectAll=buttons(dialog).find(node=>/^select all$/i.test(caption(node)));
          if(!selectAll)continue;
          selectAll.click();
          break;
        }
        for(let i=0;i<15&&!selected(menu);i++)await wait(120);
        if(menu.getAttribute('aria-expanded')==='true')menu.click();
      }
      if(selected(menu)){
        tenantProbe.state='all_selected';
        for(let i=0;i<30;i++){
          await wait(250);
          const refresh=buttons(document).find(node=>/refresh cases/i.test(node.title||node.getAttribute('aria-label')||caption(node)));
          if(refresh?.disabled||/loading cases/i.test(document.body.innerText))continue;
          const count=document.querySelector('[title="Total cases"]')?.innerText.match(/[\d,]+/)?.[0]?.replaceAll(',','');
          if(/^\d+$/.test(count??''))tenantProbe.viewCount=Number(count);
          const rows=[...document.querySelectorAll('h4')].map(heading=>{
            const cells=heading.parentElement.parentElement.innerText.split('\n').map(v=>v.trim()).filter(Boolean);
            const number=cells[0]?.match(/^#\s*(\d+)$/)?.[1];
            const tenant=cells[cells.indexOf(heading.innerText.trim())-1]?.toLowerCase();
            if(number&&/^[a-z0-9_-]+$/.test(tenant)&&cells.includes('Open'))
              return {number,tenant,title:heading.innerText.trim(),owner:cells.find(v=>v.includes('@'))};
          }).filter(Boolean);
          if(!rows.length&&tenantProbe.viewCount!==0)continue;
          tenantProbe.renderedRows=rows;
          for(const row of rows)menuTenantIds.add(row.tenant);
          break;
        }
      }
    }
  }
  let mine;
  if(assignedToMe){
    const isMine=value=>/^(assigned to me|my cases|được giao cho tôi)$/i.test(value?.trim());
    const usable=value=>value&&!/^(all|any|unassigned|none|null|undefined|\*)$/i.test(value);
    const currentFilter=backlog.searchParams.get('assignee_filter');
    if(/^(me|mine|assigned_to_me)$/i.test(currentFilter))mine=currentFilter;
    if(!mine){
      const options=Array.from(document.querySelectorAll('select option')).filter(option=>
        isMine(option.textContent)&&option.closest('select')?.getClientRects().length);
      if(options.length===1&&usable(options[0].value))mine=options[0].value;
    }
    if(!mine){
      // Only toggle a labelled list filter in the temporary tab. Never click a row action.
      let filters=Array.from(document.querySelectorAll('input[type=checkbox],input[type=radio],[role=switch],[role=checkbox],[aria-pressed]'))
        .filter(node=>!node.closest('tr,[role=row],dialog,[role=dialog]')&&
          (isMine(node.innerText)||isMine(node.getAttribute('aria-label'))||Array.from(node.labels??[]).some(label=>isMine(label.textContent))));
      if(!filters.length){
        const menus=[...document.querySelectorAll('[role=combobox],[aria-haspopup=listbox]')]
          .filter(node=>node.getClientRects().length&&!node.closest('tr,[role=row],dialog,[role=dialog]')&&
            /\bassignee\b/i.test([node.innerText,node.getAttribute('aria-label'),node.labels?.[0]?.textContent].join(' ')));
        if(menus.length===1){
          menus[0].click();
          for(let retry=0;retry<8&&!filters.length;retry++){
            await new Promise(resolve=>setTimeout(resolve,150));
            filters=[...document.querySelectorAll('[role=listbox] [role=option]')]
              .filter(node=>node.getClientRects().length&&isMine(node.innerText));
          }
        }
      }
      if(filters.length!==1)return {error:'HSP_ASSIGNED_TO_ME_FILTER_UNAVAILABLE'};
      const filter=filters[0];
      if(filter.checked||['aria-checked','aria-selected','aria-pressed'].some(k=>filter.getAttribute(k)==='true'))mine=currentFilter;
      else{
        const start=performance.now();
        filter.click();
        for(let i=0;i<20&&!mine;i++){
          await new Promise(resolve=>setTimeout(resolve,250));
          for(const entry of performance.getEntriesByType('resource').slice().reverse()){
            if(entry.startTime<start)break;
            const url=new URL(entry.name);
            if(url.origin!==origin||url.pathname!==backlog.pathname)continue;
            const next=url.searchParams.get('assignee_filter');
            if(usable(next)&&next!==currentFilter){mine=next;break;}
          }
        }
      }
    }
    if(!usable(mine))return {error:'HSP_ASSIGNEE_FILTER_UNVERIFIED'};
  }
  const prefix=backlog.pathname.split('/cases/')[0];
  const failures=[];
  const deadline=Date.now()+15500;
  const valid=id=>typeof id==='string'&&/^[\w-]{1,100}$/.test(id);
  async function get(url,step){
    if(Date.now()>=deadline)return null;
    try{
      const response=await fetch(url,{method:'GET',redirect:'error',signal:AbortSignal.timeout(3000)});
      if(!response.ok){
        let detail;
        try{
          const text=await response.text();
          detail=text.replace(/(?:authorization|cookie|bearer|password|api[-_]?key|token|secret)\b.*/ig,'[redacted]')
            .replace(/https?:\/\/\S+|[\w.-]+@[\w.-]+|[\w-]{32,}/g,'[redacted]').replace(/\s+/g,' ').trim().slice(0,220);
        }catch{}
        throw Object.assign(Error('HTTP_'+response.status),{detail});
      }
      const body=await response.json();
      if(body.error||body.success===false)throw Error('API_ERROR');
      return body.payload??body.data??body;
    }catch(e){
      failures.push({step,error:/^(HTTP_\d+|API_ERROR)$/.test(e.message)?e.message:'READ_FAILED',...(e.detail?{detail:e.detail}:{})});
      return null;
    }
  }
  const items=data=>Array.isArray(data)?data:
    [data?.items,data?.rows,data?.results,data?.cases,data?.tenants,data?.data].find(Array.isArray);
  const pick=(row,keys)=>Object.fromEntries(keys.filter(key=>['string','number','boolean'].includes(typeof row?.[key]))
    .map(key=>[key,typeof row[key]==='string'?row[key].slice(0,240):row[key]]));
  const tenantURL=urls.find(u=>/^\/api\/[\w-]+\/tenants\/?$/.test(u.pathname));
  const tenantData=tenantURL?await get(tenantURL,'tenants'):null;
  const ids=new Set(menuTenantIds);
  const current=backlog.searchParams.get('tenant_id');
  if(valid(current)&&!/^all(_tenants)?$/i.test(current))ids.add(current);
  for(const id of tenantHints)if(valid(id)&&!/^all(_tenants)?$/i.test(id))ids.add(id);
  for(const url of urls){
    const id=url.searchParams.get('tenant_id');
    if(valid(id)&&!/^all(_tenants)?$/i.test(id)&&url.pathname.startsWith('/api/'))ids.add(id);
  }
  if(typeof document!=='undefined'){
    for(const node of document.querySelectorAll('select[name*="tenant" i] option,[data-tenant-id]')){
      const id=node.dataset?.tenantId??node.value;
      if(valid(id)&&!/^all$/i.test(id))ids.add(id);
    }
  }
  const tenantRows=items(tenantData)??items(tenantData?.hits)??items(tenantData?.hits?.hits)??items(tenantData?.tenants)??items(tenantData?.data)??[];
  for(const entry of tenantRows){
    const row=entry?._source??entry;
    const id=typeof row==='string'?row:String(row?.tenant_id??row?.tenantId??row?.id??row?.value??row?._id??entry?._id??'');
    if(valid(id)&&!/^all(_tenants)?$/i.test(id))ids.add(id);
  }
  if(tenantId&&!ids.has(tenantId)&&!caseSnapshot)return {error:'HSP_TENANT_VIEW_REQUIRED'};
  const candidates=tenantId?[tenantId]:[...ids];
  if(!candidates.length&&!tenantId)candidates.push(null);
  const attempts=[];
  const columns=['id','case_id','caseId','title','name','severity','status','case_status','created_at','tenant_id','assignee','breach_at'];
  async function linkedAlerts(key,id){
    if(!valid(key)||!valid(id))return {error:'HSP_CASE_AND_TENANT_REQUIRED'};
    const url=new URL(prefix+'/cases/'+key+'/alerts',origin);
    url.searchParams.set('tenant_id',id);
    const data=await get(url,'case_alerts');
    const list=[data?.alerts,data?.linked_alerts,data?.alert_list,data?.hits?.hits,data?.hits,data?.data?.alerts,data]
      .map(items).find(Array.isArray);
    if(!list)return {error:data==null?failures.at(-1)?.error??'HSP_ALERT_READ_FAILED':'HSP_LINKED_ALERT_FORMAT_UNKNOWN',
      fields:Object.keys(data??{}).filter(k=>/^[a-z_]{1,40}$/i.test(k)).slice(0,15)};
    const rows=list.map(row=>row?._source?{_id:row._id,...row._source}:row);
    if(rows.some(row=>!row||typeof row!=='object'))return {error:'HSP_LINKED_ALERT_FORMAT_UNKNOWN'};
    if(rows.some(row=>(row.tenant_id!=null&&String(row.tenant_id)!==id)||
       (row.case_id!=null&&String(row.case_id)!==key)))return {error:'HSP_ALERT_SCOPE_MISMATCH'};
    const selected=rows.slice(0,limit).map(row=>{
      const alert=pick(row,[...columns,'_id','alert_id','source','reference','sourceRef','alert_status','rule_name','timestamp','source_ip','destination_ip','destination_port','protocol','action','outcome','event_action','src_ip','dst_ip','dst_port']);
      if(typeof row.description==='string')alert.description=row.description.slice(0,4000);
      return alert;
    });
    if(selected.some(row=>!Object.keys(row).length))return {error:'HSP_ALERT_FIELDS_UNKNOWN'};
    return {scope:'case_alerts',recordId:key,tenantId:id,returnedCount:selected.length,
      total:data?.total?.value??data?.total??rows.length,rows:selected};
  }
  if(scope==='case_alerts'){
    const id=tenantId??current;
    if(!valid(id)||!valid(recordId))return {error:'HSP_CASE_AND_TENANT_REQUIRED'};
    const url=new URL(prefix+'/cases/'+recordId,origin);
    url.searchParams.set('tenant_id',id);
    const detail=await get(url,'case_detail');
    const row=detail?.case??detail;
    if(String(row?.id??row?.case_id)!==recordId||String(row?.tenant_id)!==id)return {error:'HSP_CASE_IDENTITY_UNVERIFIED'};
    if(caseSnapshot){
      const alerts=await linkedAlerts(recordId,id);
      return {record:pick(row,columns),title:row.title,description:row.description,resolutionStatus:row.resolutionStatus,tasks:(row.tasks??[]).map(task=>({
        id:task.id,status:task.status,title:task.title,formData:task.formData,formSchema:task.form_schema
      })),alerts};
    }
    return linkedAlerts(recordId,id);
  }
  async function search(id,mode){
    const url=new URL(backlog.pathname,origin);
    for(const key of ['sort','timeRange','timeFrom','timeTo','status_filter','assignee_filter']){
      if(mode!=='view'&&key!=='sort')continue;
      for(const value of backlog.searchParams.getAll(key))url.searchParams.append(key,value);
    }
    if(id)url.searchParams.set('tenant_id',id);
    if(mode==='open')url.searchParams.set('status_filter','Open');
    if(assignedToMe)url.searchParams.set('assignee_filter',mine);
    url.searchParams.set('from',String(offset));
    url.searchParams.set('limit',String(limit));
    const data=await get(url,'cases');
    const rows=items(data);
    const status=row=>String(row.case_status??row.status??'').trim();
    attempts.push({tenantId:id,mode,count:rows?.length??null,
      statuses:[...new Set((rows??[]).map(status))].slice(0,10),
      fields:rows?undefined:Object.keys(data??{}).slice(0,12)});
    const match=rows?.find(row=>/^open$/i.test(status(row))&&
      (!id||row.tenant_id==null||String(row.tenant_id)===id));
    return {id,match,rows:rows??[],total:data?.total};
  }
  let first,found;
  const scanAll=assignedToMe&&!tenantId;
  const scanned=[];

  for(const mode of assignedToMe?['open']:['view','open','unfiltered']){
    for(let i=0;i<candidates.length&&(scanAll||!found)&&Date.now()<deadline;i+=3){
      const batch=await Promise.all(candidates.slice(i,i+3).map(id=>search(id,mode)));
      first??=batch[0];
      scanned.push(...batch);
      found??=batch.find(result=>result.match);
    }
    if(found)break;
  }
  const chosen=found??first;
  if(assignedToMe){
    if(!chosen||attempts.every(attempt=>attempt.count===null))return {error:'HSP_ASSIGNEE_QUERY_FAILED'};
    const allRows=scanned.flatMap(result=>result.rows);
    const owners=new Set(allRows.map(row=>typeof row.assignee==='string'?row.assignee.trim().toLowerCase():''));
    if(scanned.some(result=>result.id&&result.rows.some(row=>row.tenant_id!=null&&String(row.tenant_id)!==result.id)))return {error:'HSP_TENANT_MISMATCH'};
    if(owners.size>1||owners.has('')||allRows.some(row=>!/^open$/i.test(row.case_status??row.status)))
      return {error:'HSP_ASSIGNEE_FILTER_UNVERIFIED'};
    if(mine.includes('@')&&owners.size&&!owners.has(mine.toLowerCase()))return {error:'HSP_ASSIGNEE_MISMATCH'};
  }
  const report={scope:'cases_api',attempts,failures,tenantCount:ids.size,observedTenants:[...ids],
    tenantId:chosen?.id,assignedToMe,from:offset,total:chosen?.total??null,
    rows:chosen?.rows.slice(0,limit).map(row=>pick(row,columns))??[],
    openCase:found?pick(found.match,columns):null};
  if(scanAll){
    const {renderedRows=[],...diagnostics}=tenantProbe;
    report.tenantProbe=diagnostics;
    const matched=renderedRows.every(row=>scanned.some(group=>group.id===row.tenant&&
      group.rows.some(item=>item.title===row.title&&item.assignee===row.owner)));
    report.allTenantsSelected=tenantProbe.state==='all_selected';
    report.viewVerified=report.allTenantsSelected&&matched&&renderedRows.length===tenantProbe.viewCount&&
      scanned.reduce((sum,result)=>sum+result.total,0)===tenantProbe.viewCount;
    const visible=renderedRows.find(row=>row.tenant===found?.id&&row.title===found?.match?.title);
    if(visible)report.caseNumber=visible.number;

    report.directoryObserved=tenantRows.length>0;
    report.uncheckedTenants=candidates.filter(id=>!attempts.some(a=>a.tenantId===id&&a.count!==null));
    report.byTenant=scanned.map(result=>({tenantId:result.id,total:result.total??null,
      rows:result.rows.slice(0,limit).map(row=>pick(row,columns))}));
    report.total=report.uncheckedTenants.length||scanned.some(result=>!Number.isSafeInteger(result.total))
      ?null:scanned.reduce((sum,result)=>sum+result.total,0);
  }
  if(!found)return report;
  const key=String(found.match.id??found.match.case_id??found.match.caseId??'');
  if(!valid(key))return report;
  const detailURL=new URL(prefix+'/cases/'+key,origin);
  if(found.id)detailURL.searchParams.set('tenant_id',found.id);
  const detail=await get(detailURL,'case_detail');
  const record=detail?.case??detail;
  if(record&&String(record.id??record.case_id??record.caseId)===key&&
      (!found.id||record.tenant_id==null||String(record.tenant_id)===found.id)){
    report.detail=pick(record,columns);
    report.severityAccess={current:record.severity,source:'case_detail',
      ...pick(record,['canEditSeverity','can_edit_severity','canUpdateSeverity','can_update_severity']),
      permissions:pick(record.permissions,['editSeverity','edit_severity','updateSeverity','update_severity']),
      severityActions:[record.permissions,record.actions,record.allowed_actions,record.allowedActions].flatMap(list=>
        Array.isArray(list)?list.filter(item=>typeof item==='string'&&/severity/i.test(item)):[])};
    report.availableFields=Object.keys(record).filter(k=>/task|description|analysis|fill|close|resol|summary|classification|verdict|action|permission/i.test(k));
    if(Array.isArray(record.tasks)){
      report.tasks=record.tasks.slice(0,30).map(task=>{
        const summary=pick(task,['id','title','name','status','required','isRequired','completed','group']);
        const bounded=value=>{
          if(value==null)return;
          const json=JSON.stringify(value);
          return json.length<=6000?value:{truncated:true,preview:json.slice(0,6000)};
        };
        if(['sop_triage','sop_resolution','conclusion','close_case'].includes(task.id)){
          summary.formSchema=bounded(task.form_schema);
        }
        if(!/^(done|completed)$/i.test(task.status))return summary;
        summary.formData=bounded(task.formData);
        summary.formDataState=task.formData==null?'missing':Object.keys(task.formData).length?'populated':'empty';
        const saved=record.formData?.[task.id]??record.taskFormData?.[task.id]??record.task_form_data?.[task.id];
        if(saved!=null)summary.caseTaskData=bounded(saved);
        const content={};
        for(const field of ['description','analysis','result','output','comment','notes','recommendation','resolution','summary','content']){
          if(typeof task[field]==='string'&&task[field].trim())content[field]=task[field].slice(0,3000);
        }
        const logs=[task.logs,task.comments,task.history].find(Array.isArray)??[];
        summary.entries=logs.slice(-5).map(log=>typeof log==='string'?log.slice(0,1500):pick(log,['message','content','text','comment','created_at']));
        return {...summary,content,fields:Object.keys(task).slice(0,40)};
      });
      if(typeof record.description==='string')report.caseDescription=record.description.slice(0,4000);
      report.formFields=Object.keys(record).filter(name=>/form|task|triage|resolution|recommend|conclusion/i.test(name));
    }
    const linked=await linkedAlerts(key,found.id??record.tenant_id);
    if(linked.error){report.linkedError=linked.error;report.linkedFields=linked.fields;}
    else {
      report.linkedAlerts=linked.total;
      report.alertSample=linked.rows.slice(0,3);
    }
    report.formMetadata=Object.fromEntries(report.availableFields.filter(k=>k!=='tasks')
      .map(k=>[k,{type:record[k]===null?'null':typeof record[k],populated:record[k]!=null&&record[k]!==''}]));
  }else if(record)failures.push({step:'case_detail',error:'IDENTITY_UNVERIFIED'});
  return report;
}

export async function hspContext(background=false){
  const origin='https://hsp.your-domain.example.com';
  if(location.origin!==origin)return {};
  const ids=new Set();
  const dashboards=new Set();
  const queried=new Set();
  let directoryObserved=false;
  if(background&&document.hidden&&location.pathname.startsWith('/operations/alerts')){
    const menus=[...document.querySelectorAll('[role=combobox],[aria-haspopup=listbox]')].filter(node=>
      !node.closest('form,tr,[role=row],dialog')&&node.getClientRects().length&&
      /tenant|customer|khách hàng/i.test([node.innerText,node.getAttribute('aria-label'),node.labels?.[0]?.textContent].join(' ')));
    if(menus.length===1){
      const menu=menus[0];
      if(menu.getAttribute('aria-expanded')==='false'&&!menu.dataset.siemOpened){
        menu.dataset.siemOpened='1';
        menu.click();
        await new Promise(resolve=>setTimeout(resolve,300));
      }
      const list=document.getElementById(menu.getAttribute('aria-controls')||'');
      for(const option of list?.querySelectorAll('[role=option]')??[]){
        const id=option.dataset.tenantId??option.dataset.value??option.getAttribute('value');
        if(id&&!/^(all|any|none)$/i.test(id))ids.add(id);
      }
    }
  }
  for(const entry of performance.getEntriesByType('resource')){
    const url=new URL(entry.name);
    if(url.origin!==origin||!url.pathname.startsWith('/api/'))continue;
    if(url.searchParams.has('tenant_id'))ids.add(url.searchParams.get('tenant_id'));
    if(/^\/api\/(?:[\w-]+\/)*tenants\/?$/.test(url.pathname)&&!queried.has(url.href)){
      queried.add(url.href);
      try{
        const res=await fetch(url,{method:'GET',redirect:'error',signal:AbortSignal.timeout(2500)});
        if(!res.ok)continue;
        const body=await res.json();
        const data=body.payload??body.data??body;
        const options=[data,data.tenants,data.items,data.rows,data.hits,data.hits?.hits,data.results,data.data,data.data?.items,data.tenants?.items,data.options,data.customers,data.list,data.records,data.data?.tenants].find(Array.isArray);
        for(const entry of options??[]){
          const item=entry?._source??entry;
          const id=typeof item==='string'?item:item?.tenant_id??item?.tenantId??item?.tenant_code??item?.code??item?.id??item?.value??entry?._id;
          if(typeof id==='string'&&/^[\w-]{1,100}$/.test(id)&&!/^(all|any|none)$/i.test(id)){
            ids.add(id);
            directoryObserved=true;
          }
        }
      }catch{continue;}
    }
  }
  for(const option of document.querySelectorAll('select[name*="tenant" i] option,[data-tenant-id]')){
    ids.add(option.dataset.tenantId??option.value);
  }
  for(const link of document.querySelectorAll('a[href]')){
    if(link.origin===origin&&/dashboard|overview|tổng quan/i.test(link.innerText+' '+link.pathname)
       &&/^\/[\w/-]+$/.test(link.pathname)&&!/(logout|delete|signout)/i.test(link.pathname))dashboards.add(link.pathname);
  }
  return {directoryObserved,ids:[...ids].filter(id=>typeof id==='string'&&/^[\w-]{1,100}$/.test(id)),dashboards:[...dashboards]};
}

export function hspCaseControls(key,open=false,tenantId='',title=''){
  if(location.origin!=='https://hsp.your-domain.example.com')return {};
  const links=[...document.querySelectorAll('a[href]')];
  const detailPath=link=>{
    if(link.origin!==location.origin||!/^\/(operations\/)?cases?\/?$/.test(link.pathname))return;
    const params=new URLSearchParams(link.search);
    for(const name of ['caseId','case_id'])if(params.get(name)===key)return link.pathname+'?'+name+'='+encodeURIComponent(key);
  };
  const direct=link=>link.origin===location.origin&&/^\/(operations\/)?cases?\/[\w-]+\/?$/.test(link.pathname)&&link.pathname.split('/').filter(Boolean).at(-1)===key;
  const panel=[...document.querySelectorAll('[role=dialog],dialog,aside,[data-case-id]')].find(node=>
    node.getClientRects().length&&(node.dataset.caseId===key||node.innerText?.includes(key))&&
    node.querySelector('textarea,[contenteditable=true],form'));
  if(!direct(location)&&!detailPath(location)&&!panel){
    const path=links.find(direct)?.pathname??links.map(detailPath).find(Boolean);
    if(path||!open||!document.hidden)return {detailPath:path};
    const rows=[...document.querySelectorAll('tr,[role=row],[data-case-id]')].filter(node=>
      node.dataset.caseId===key||node.innerText?.split(/\s+/).includes(key));
    const view=rows.flatMap(row=>[...row.querySelectorAll('button,[role=button]')]).filter(node=>
      !node.closest('form')&&/^(view case|view details|case details|xem chi tiết)$/i.test((node.getAttribute('aria-label')||node.innerText||'').trim()));
    if(view.length===1){view[0].click();return {opened:true};}
    return {};
  }
  const root=panel??document.querySelector('main')??document.body;
  const caseRequest=performance.getEntriesByType('resource').some(entry=>{
    const url=new URL(entry.name);
    return url.origin===location.origin&&url.pathname.endsWith('/cases/'+key)&&
      (!tenantId||url.searchParams.get('tenant_id')===tenantId);
  });
  if(!panel&&!caseRequest&&!root.innerText.includes(key)&&!(title&&root.innerText.includes(title)))
    return {state:'CASE_CONTENT_UNVERIFIED'};
  const actions=[...root.querySelectorAll('button,[role=button]')].map(node=>
    (node.getAttribute('aria-label')||node.innerText||'').trim()).filter(label=>
    /^(fill|close|resolve|edit|save|update|complete|đóng|chỉnh sửa)( case)?$/i.test(label));
  const fields=[...root.querySelectorAll('input:not([type=hidden]):not([type=password]),textarea,select,[role=combobox],[contenteditable=true],button[aria-haspopup],button[title*="severity" i],[role=button][aria-label*="severity" i]')]
    .filter(node=>node.getClientRects().length)
    .map(node=>({label:(node.labels?.[0]?.innerText||node.getAttribute('aria-label')||node.name||node.title||node.parentElement?.querySelector('label')?.innerText||node.previousElementSibling?.innerText||'').slice(0,100),
      type:node.type||node.tagName,disabled:node.matches(':disabled,[aria-disabled=true]'),readOnly:node.readOnly||node.getAttribute('aria-readonly')==='true',required:node.required||node.getAttribute('aria-required')==='true',
      choices:node.options?[...node.options].map(o=>o.text).filter(s=>/^(true positive|false positive|indeterminate|resolved|closed|open)$/i.test(s)):undefined}));
  const severityLabel=/\bseverity\b|mức độ nghiêm trọng/i;
  const controls=root.querySelectorAll('select,input:not([type=hidden]),button,[role=combobox],[role=button],[role=listbox],[aria-haspopup],[contenteditable=true]');
  const severity=[];
  const label=[...root.querySelectorAll('span')].find(node=>node.innerText.trim().toLowerCase()==='severity'&&node.getClientRects().length);
  const picker=label?.nextElementSibling;
  if(picker?.classList.contains('group/sev')){
    const disabled=picker.getAttribute('aria-disabled')==='true'||!picker.classList.contains('cursor-pointer');
    severity.push({label:'Severity',isSeverity:true,type:'custom',value:picker.innerText.trim(),disabled,readOnly:disabled});
  }
  for(const node of controls){
    if(!node.getClientRects().length||node.closest('nav,header nav,[role=navigation],aside nav'))continue;
    const labelled=(node.getAttribute('aria-labelledby')||'').split(/\s+/).map(id=>document.getElementById(id)?.innerText).join(' ');
    const adjacent=node.previousElementSibling?.innerText?.trim()??'';
    const labels=[node.getAttribute('aria-label'),labelled,node.name,node.id,node.title,node.labels?.[0]?.innerText,
      node.getAttribute('data-testid'),node.parentElement?.querySelector(':scope > label')?.innerText,
      adjacent.length<40?adjacent:'',node.innerText?.length<60?node.innerText:''].filter(Boolean).join(' ').replace(/[_-]/g,' ');
    if(!severityLabel.test(labels)||/priority|filter|search/i.test(labels))continue;
    severity.push({label:'Severity',isSeverity:true,type:node.getAttribute('role')||node.tagName,
      disabled:node.matches(':disabled')||Boolean(node.closest('[aria-disabled=true],[inert]')),
      readOnly:Boolean(node.readOnly||node.getAttribute('aria-readonly')==='true'),
      choices:node.options?[...node.options].map(option=>option.text.trim()).slice(0,12):undefined});
  }
  const relevant=fields.filter(field=>field.label&&!/notifications|severity/i.test(field.label));
  return {actions,fields:[...severity,...relevant],state:severity.length?'SEVERITY_CONTROL_FOUND':'SEVERITY_CONTROL_NOT_RENDERED',source:'rendered case controls'};
}
