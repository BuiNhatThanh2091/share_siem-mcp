import {surveyCases} from './hspSurvey.mjs';

const origin='https://hsp.your-domain.example.com';

// Runs in an isolated world on the background case page.
export async function casePage({job,step,form,title,previous,deadline}){
  const wait=()=>new Promise(resolve=>setTimeout(resolve,150));
  const norm=s=>String(s??'').trim().replace(/\s+/g,' ').toLowerCase();
  const visible=e=>e.getClientRects().length>0;
  const elements=(selector,root=document)=>[...root.querySelectorAll(selector)].filter(visible);
  const button=(label,root)=>elements('button',root).find(e=>norm(e.innerText)===norm(label)&&!e.disabled);
  const ready=()=>{
    const heading=document.querySelector('h1');
    return location.origin==='https://hsp.your-domain.example.com'&&document.hidden&&
      location.pathname==='/operations/cases/'+job.caseNumber&&
      new URLSearchParams(location.search).get('tenant_id')===job.tenantId&&
      heading?.title.startsWith('#'+job.caseNumber+' ')&&(!title||norm(heading.title)===norm('#'+job.caseNumber+' '+title));
  };
  function guard(){
    if(!ready()||Date.now()>=deadline)throw Error('HSP_CASE_CONTEXT_CHANGED');
  }
  async function until(fn){
    for(let i=0;i<30&&Date.now()<deadline;i++){
      const value=fn();
      if(value)return value;
      await wait();
    }
    throw Error('HSP_CONTROL_NOT_READY');
  }
  function click(node){
    guard();
    if(!node||node.disabled||node.getAttribute('aria-disabled')==='true')throw Error('HSP_CONTROL_DISABLED');
    node.click();
  }
  function change(node,value){
    guard();
    if(node.readOnly||node.disabled)throw Error('HSP_FIELD_LOCKED');
    const setter=Object.getOwnPropertyDescriptor(Object.getPrototypeOf(node),'value').set;
    setter.call(node,value);
    node.dispatchEvent(new Event('input',{bubbles:true}));
    node.dispatchEvent(new Event('change',{bubbles:true}));
  }
  try{
    guard();
    if(step==='form'){
      if(button('TASKS'))click(button('TASKS'));
      const card=await until(()=>elements('.kanban-card').find(node=>
        node.innerText.split('\n')[0].trim()==='Task '+form.step&&norm(node.innerText).includes(norm(form.title))));
      click(card);
      const editor=await until(()=>elements('input[placeholder="Enter task title..."]').find(e=>norm(e.value)===norm(form.title)));
      const controls=elements('textarea,select').filter(e=>e.parentElement.querySelector('label'));
      const updates=form.schema.map(field=>{
        const matches=controls.filter(e=>norm(e.parentElement.querySelector('label span')?.innerText)===norm(field.label));
        if(matches.length!==1)throw Error('HSP_TASK_FIELD_MISMATCH');
        const node=matches[0];
        const value=form.data[field.key];
        if(node.tagName!=='SELECT')return [node,value];
        const option=[...node.options].find(o=>norm(o.text)===norm(value));
        if(!option)throw Error('HSP_TASK_CHOICE_MISSING');
        return [node,option.value];
      });
      for(const [node,value] of updates)change(node,value);
      await wait();
      if(!editor.isConnected||updates.some(([node,value])=>node.value!==value))throw Error('HSP_FORM_NOT_APPLIED');
      click(button('Save Changes'));
      await until(()=>!editor.isConnected||!visible(editor));
    }else if(step==='severity'){
      const label=await until(()=>elements('span').find(e=>norm(e.innerText)==='severity'));
      const picker=label.nextElementSibling;
      if(!picker?.classList.contains('group/sev'))throw Error('HSP_SEVERITY_UNKNOWN');
      if(norm(picker.innerText)!=='medium'){
        click(picker);
        const medium=await until(()=>button('Medium',label.parentElement));
        click(medium);
      }
    }else if(step==='description'){
      click(button('DETAIL'));
      click(await until(()=>button('Edit Description')));
      const box=await until(()=>elements('textarea[placeholder="Enter the case description in Markdown..."]')[0]);
      if(box.value.replace(/\r/g,'')!==(previous??'').replace(/\r/g,''))throw Error('HSP_DESCRIPTION_CHANGED');
      change(box,job.description);
      await wait();
      if(box.value!==job.description)throw Error('HSP_DESCRIPTION_NOT_APPLIED');
      click(button('Save',box.parentElement.parentElement));
      await until(()=>!box.isConnected||!visible(box));
    }else if(step==='resolve'){
      click(button('Resolve'));
      for(let i=0;i<15;i++){
        await wait();
        const dialog=elements('[role=dialog],dialog,[role=alertdialog]').find(e=>/resolve case|close case/i.test(e.innerText));
        if(!dialog)continue;
        const classification=job.forms.find(f=>f.id==='close_case').data.close_status;
        for(const field of elements('select,textarea',dialog)){
          if(field.tagName==='SELECT'){
            const option=[...field.options].find(o=>norm(o.text)===norm(classification));
            if(!option)throw Error('HSP_RESOLVE_CHOICE_UNKNOWN');
            change(field,option.value);
          }else if(/summary|conclusion|kết luận|resolution/i.test(field.placeholder+' '+field.parentElement.innerText)){
            change(field,job.forms.find(f=>f.id==='conclusion').data.final_finding);
          }else throw Error('HSP_RESOLVE_FIELD_UNKNOWN');
        }
        await wait();
        click(button('Resolve',dialog)||button('Resolve case',dialog)||button('Confirm',dialog));
        break;
      }
    }else throw Error('HSP_UNKNOWN_STEP');
    return {ok:true};
  }catch(error){
    return {error:/^HSP_[A-Z_]+$/.test(error.message)?error.message:'HSP_UI_ERROR'};
  }
}

export function checkPlan(job,snapshot){
  const {record,title,tasks,alerts}=snapshot;
  if(!record||!title||record.tenant_id!==job.tenantId||(record.id??record.case_id)!==job.recordId)
    throw Error('HSP_CASE_IDENTITY_MISMATCH');
  if(!/^open$/i.test(record.status??record.case_status))throw Error('HSP_NOT_OPEN');
  if(record.assignee?.toLowerCase()!=='your.email@example.com')throw Error('HSP_NOT_ASSIGNED_TO_ME');
  if(job.action==='severity'||job.action==='preview'&&!job.forms.length)return [];
  const ids=alerts?.rows?.map(row=>row.alert_id??row.id??row._id);
  if(!ids?.length||ids.length!==alerts.total||new Set(ids).size!==ids.length||
     ids.length!==job.alertIds.length||ids.some(id=>!job.alertIds.includes(id)))throw Error('HSP_ALERT_COVERAGE_CHANGED');
  return job.forms.map(form=>{
    const task=tasks.find(t=>t.id===form.id);
    const schema=task?.formSchema;
    if(!task?.title||!Array.isArray(schema)||schema.length!==Object.keys(form.data).length||
       schema.some(field=>!form.data[field.key]||field.options&&!field.options.includes(form.data[field.key])))
      throw Error('HSP_TASK_SCHEMA_CHANGED');
    return {...form,title:task.title,schema};
  });
}

export async function runHspCase(job){
  if(Date.now()>=job.expiresAt)throw Error('HSP_EXPIRED_REQUEST');
  const deadline=Math.min(job.expiresAt,Date.now()+74000);
  const [source]=await chrome.tabs.query({url:origin+'/*'});
  if(!source)throw Error('HSP_TAB_REQUIRED');
  const url=origin+'/operations/cases/'+job.caseNumber+'?tenant_id='+encodeURIComponent(job.tenantId);
  const tab=await chrome.tabs.create({windowId:source.windowId,url,active:false});
  const completed=[];
  const progressKey='hsp-progress-'+job.recordId;
  async function progress(pending){
    if(chrome.storage?.session)await chrome.storage.session.set({[progressKey]:{
      stage,completed:[...completed],pending,at:Date.now()
    }});
  }
  let current,stage='inspect';
  const sleep=()=>new Promise(resolve=>setTimeout(resolve,400));
  async function inject(func,args){
    const live=await chrome.tabs.get(tab.id);
    if(live.active||Date.now()>=deadline)throw Error('HSP_CASE_CONTEXT_CHANGED');
    const [out]=await chrome.scripting.executeScript({target:{tabId:tab.id},func,args:[args]});
    if(!out?.result)throw Error('HSP_NO_RESPONSE');
    return out.result;
  }
  async function read(){
    const result=await inject(surveyCases,{tenantId:job.tenantId,recordId:job.recordId,
      scope:'case_alerts',caseSnapshot:true,limit:500});
    if(result.error)throw Error(result.error);
    return result;
  }
  const medium=s=>/^(M|MEDIUM)$/i.test(s.record.severity);
  const resolved=s=>/^(closed|resolved)$/i.test(s.record.status??s.record.case_status);
  const saved=(s,f)=>Object.entries(f.data).every(([k,v])=>
    s.tasks.find(t=>t.id===f.id)?.formData?.[k]===v);
  async function apply(step,verify,form){
    stage=step==='form'?form.id:step;
    if(verify(current)){completed.push(stage);return;}
    checkPlan(job,current);
    await progress(true);
    const result=await inject(casePage,{job,step,form,title:current.title,previous:current.description,deadline});
    if(result.error)throw Error(result.error);
    for(let i=0;i<10;i++){
      await sleep();
      current=await read();
      if(verify(current)){completed.push(stage);await progress(false);return;}
    }
    throw Error('HSP_WRITE_UNVERIFIED');
  }
  try{
    for(let i=0;i<35;i++){
      await sleep();
      const live=await chrome.tabs.get(tab.id);
      if(live.status!=='complete'||live.url!==url)continue;
      try{current=await read();break;}
      catch(e){if(e.message!=='HSP_REQUEST_NOT_OBSERVED')throw e;}
    }
    if(!current)throw Error('HSP_CASE_LOAD_FAILED');
    if(job.expected&&['record','tasks','alerts'].some(k=>JSON.stringify(current[k])!==JSON.stringify(job.expected[k])))throw Error('HSP_SNAPSHOT_CHANGED');
    const forms=checkPlan(job,current);
    const previous=(await chrome.storage?.session?.get(progressKey))?.[progressKey];
    if(job.action==='preview')return {preview:true,...current,forms,descriptionDraft:job.description,previous};
    if(previous?.pending)throw Error('HSP_RECONCILE_REQUIRED');
    const before={status:current.record.status,severity:current.record.severity};
    for(const form of forms)await apply('form',s=>saved(s,form),form);
    await apply('severity',medium);
    if(job.action!=='severity'){
      current=await read();
      checkPlan(job,current);
      await apply('description',s=>s.description===job.description);
      if(!medium(current)||!forms.every(f=>saved(current,f)))throw Error('HSP_FILL_CHANGED');
      if(job.action==='fill_close'){
        if(current.tasks.some(t=>['sop_triage','sop_resolution'].includes(t.id)&&t.status!=='DONE'))
          throw Error('HSP_REQUIRED_TASKS_PENDING');
        await apply('resolve',resolved);
      }
    }
    const slaPending=current.tasks.filter(t=>['sop_triage','sop_resolution'].includes(t.id)&&t.status!=='DONE').map(t=>t.id);
    const verified=medium(current)&&forms.every(f=>saved(current,f))&&
      (job.action==='severity'||!slaPending.length)&&
      (job.action==='severity'||current.description===job.description)&&
      (job.action==='fill_close'?resolved(current):/^open$/i.test(current.record.status??current.record.case_status));
    return {verified,before,after:current.record,completed,slaPending,resolutionStatus:current.resolutionStatus,
      tasks:current.tasks.map(t=>({id:t.id,status:t.status}))};
  }catch(e){
    return {verified:false,stage,completed,error:/^HSP_[A-Z_]+$/.test(e.message)?e.message:'HSP_RECHECK_CASE',
      lastObserved:current?.record};
  }finally{
    const live=await chrome.tabs.get(tab.id).catch(()=>null);
    if(live&&!live.active)await chrome.tabs.remove(tab.id).catch(()=>{});
  }
}
