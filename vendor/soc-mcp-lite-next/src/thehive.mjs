import {hiveAlertPage} from '../../../edge-extension/hiveAlertPage.mjs';
import {hiveSearchPage} from '../../../edge-extension/hiveSearchPage.mjs';
import {hiveResolveOwner} from '../../../edge-extension/hiveResolveOwner.mjs';
import {hiveReadOwner} from '../../../edge-extension/hiveReadOwner.mjs';
import { isAnomalyCase, selectAlertSamples } from './mode-b.mjs';

const SEVERITY_TEXT_TO_NUM={low:1,'1':1,medium:2,'2':2,high:3,'3':3,critical:4,'4':4};
export function normalizeResolutionStatus(value){
  const raw=String(value||'').trim();
  if(!raw)return '';
  const compact=raw.toLowerCase().replace(/\s+/g,'');
  if(compact==='falsepositive')return 'False Positive';
  if(compact==='truepositive')return 'True Positive';
  if(compact==='indeterminate')return 'Indeterminate';
  if(compact==='other')return 'Other';
  if(compact==='duplicated'||compact==='duplicate')return 'Duplicated';
  return raw;
}
function parseListValues(val){
  if(Array.isArray(val))return val.map(v=>String(v||'').trim()).filter(Boolean);
  if(typeof val==='string')return val.split(',').map(v=>v.trim()).filter(Boolean);
  return [];
}
const STATUS='$vm.uiSrv.activeFilters.status.value', TAGS='$vm.uiSrv.activeFilters.tags.value', OWNER='$vm.uiSrv.activeFilters.owner.value';
const clean=s=>String(s||'').replace(/\s*[×x]\s*$/,'').trim();
const extractCustomer=(tags,fields)=>{
  const list=Array.isArray(tags)?tags.map(String):[];
  const tagVal=list.find(t=>/^kh=/i.test(t))?.replace(/^kh=/i,'')||'';
  if(tagVal.trim())return tagVal.trim().toLowerCase();
  const kh=fields&&typeof fields==='object'?fields.kH:null;
  const raw=typeof kh==='string'?kh:(kh&&typeof kh==='object'&&typeof kh.string==='string'?kh.string:'');
  return String(raw||'').trim().toLowerCase();
};
async function choose(page,model,value,code,keep=[]){
  const host=page.locator(`tags-input[ng-model="${model}"]`),input=host.locator('input.input, .tags input').first();
  const chips=host.locator('.tag-item');
  for(let i=await chips.count()-1;i>=0;i--){const label=clean(await chips.nth(i).innerText());if(!keep.some(k=>k.toLowerCase()===label.toLowerCase())){const before=await chips.count();await chips.nth(i).locator('a.remove-button').click({force:true});for(let j=0;j<20&&await chips.count()>=before;j++)await pause(100);if(await chips.count()>=before)throw Error('FILTER_FORM_CHIP_REMOVE_NOT_VERIFIED');}}
  const suggestions=host.locator('.autocomplete .suggestion-list .suggestion-item, [role="listbox"] [role="option"]');
  await input.click({force:true}).catch(()=>{});
  await input.fill('');
  for(let i=0;i<20;i++){if(!(await input.inputValue().catch(()=>''))&&(await suggestions.count())===0)break;await pause(100);}
  if(typeof input.pressSequentially==='function')await input.pressSequentially(value,{delay:25});else await input.fill(value);
  const suggestionTimeout=code==='TAG_AUTOCOMPLETE_NOT_VERIFIED'?8000:25000;
  const deadline=Date.now()+suggestionTimeout;
  let matches=[];
  while(Date.now()<deadline){
    const count=await suggestions.count();
    matches=[];
    for(let i=0;i<count;i++){
      const item=suggestions.nth(i);
      if(typeof item.isVisible==='function'&&!(await item.isVisible().catch(()=>false)))continue;
      const t=clean(await item.innerText().catch(()=>''));
      if(t.toLowerCase()===value.toLowerCase())matches.push(i);
    }
    if(matches.length>1)throw Error(code);
    if(matches.length===1)break;
    await pause(150);
  }
  if(matches.length!==1){
    if(code!=='TAG_AUTOCOMPLETE_NOT_VERIFIED')throw Error(code);
    // The Tags control accepts free text (unlike Status and Assignee). If no
    // tag suggestion is rendered, commit the exact requested tag with Enter
    // and verify the native chip before considering a data-row fallback.
    await input.press('Enter').catch(()=>{});
    for(let i=0;i<20;i++){const labels=[];for(let j=0;j<await chips.count();j++)labels.push(clean(await chips.nth(j).innerText()));if(labels.filter(s=>s.toLowerCase()===value.toLowerCase()).length===1&&!await input.inputValue())return;await pause(100);}
    await input.fill('');throw Error('TAG_AUTOCOMPLETE_UNAVAILABLE');
  }
  await suggestions.nth(matches[0]).click({force:true});
  let committed=false,labels=[];
  for(let i=0;i<40;i++){
    const iv=await input.inputValue().catch(()=>'');
    labels=[];for(let j=0;j<await chips.count();j++)labels.push(clean(await chips.nth(j).innerText()));
    if(!iv&&labels.filter(s=>s.toLowerCase()===value.toLowerCase()).length===1&&!keep.some(k=>!labels.some(s=>s.toLowerCase()===k.toLowerCase()))){committed=true;break;}
    await pause(100);
  }
  if(!committed){
    if(await input.inputValue())throw Error('FILTER_INPUT_NOT_COMMITTED');
    throw Error('FILTER_CHIP_NOT_VERIFIED');
  }
}
async function readList(page){return page.evaluate(()=>{
  const visible=e=>!!e&&e.getClientRects().length>0&&getComputedStyle(e).visibility!=='hidden';
  const text=e=>String(e?.innerText||e?.textContent||'').trim().replace(/\s+/g,' ');
  const heading=[...document.querySelectorAll('h3')].filter(visible).map(text).find(s=>/List of cases\s*\(/i.test(s))||'';
  const items=[...document.querySelectorAll('table tbody tr')].filter(visible).filter(row=>row.querySelector('a[href]')).flatMap(row=>{
    const links=[...row.querySelectorAll('a[href]')].filter(a=>/^#\d+\s*-/.test(text(a))&&/\/details$/.test(a.getAttribute('href')||''));
    if(links.length!==1)return [];
    const headers=[...row.closest('table').querySelectorAll('thead th')].map(text),vals={};
    headers.forEach((h,i)=>{if(row.cells[i])vals[h.toLowerCase()]=text(row.cells[i]);});
    const a=links[0],match=text(a).match(/^#(\d+)\s*-\s*(.*)$/);
    const routeMatch=(a.getAttribute('href')||'').match(/#!\/case\/([^/]+)\/details/);
    const tips=[...row.querySelectorAll('[uib-tooltip],[title]')].map(e=>e.getAttribute('uib-tooltip')||e.getAttribute('title')||'').map(s=>s.trim());
    const ownerIndex=headers.findIndex(h=>/^Assignee$/i.test(h)),ownerCell=ownerIndex>=0?row.cells[ownerIndex]:null;
    const owner=ownerCell?[ownerCell,...ownerCell.querySelectorAll('[uib-tooltip],[title]')].map(e=>e.getAttribute('uib-tooltip')||e.getAttribute('title')).find(Boolean)||text(ownerCell):'';
    const tags=[...row.querySelectorAll('.label,[data-tag],.tag-list span')].filter(visible).map(e=>e.getAttribute('data-tag')||text(e));
    const status=[...new Set([row.getAttribute('data-status'),...tips,...[...row.cells].map(text)].filter(s=>/^(Open|Closed|Resolved|Deleted)$/i.test(s||'')))];
    const customers=[...new Set((row.innerText.match(/\bkH=([A-Za-z0-9_.-]+)/gi)||[]).map(s=>s.slice(3).toLowerCase()))];
    return [{caseId:match?.[1],routeId:routeMatch?.[1]||null,title:match?.[2],customer:customers.length===1?customers[0]:null,assignee:owner,status:status.length===1?status[0]:null,tags}];
  });
  const appliedState={};
  const lists=[...document.querySelectorAll('ul,ol')].filter(visible).filter(list=>[...list.children].some(e=>/^\d+\s+filter\(s\) applied:\s*$/i.test(text(e))));
  for(const list of lists)for(const li of [...list.children]){const label=li.querySelector('strong');if(!label)continue;const key=text(label).replace(/:\s*$/,'').trim().toLowerCase();if(!/^[a-z][a-z0-9 _.-]*$/.test(key))continue;const copy=li.cloneNode(true);copy.querySelectorAll('strong,a,button').forEach(e=>e.remove());const value=text(copy);if(value)appliedState[key]=value.split(/,\s*/).map(v=>v.trim()).filter(Boolean);}
  const formFilters={};for(const input of document.querySelectorAll('form[name="filtersForm"] tags-input[ng-model]')){const key=input.getAttribute('ng-model')?.match(/activeFilters\.([^.]+)\.value$/)?.[1];if(key)formFilters[key]=[...input.querySelectorAll('.tag-item')].filter(visible).map(e=>text(e).replace(/\s*[×x]\s*$/,'').trim());}
  return {heading,items,page:document.querySelector('.pagination li.pagination-page.active, ul.pagination li.active')?.textContent.trim()||null,pageSize:Number(document.querySelector('select[ng-model*="pageSize"],select')?.value?.replace('number:',''))||100,nextDisabled:!document.querySelector('ul.pagination li.pagination-next:not(.disabled) a, .pagination li.pagination-next:not(.disabled) a'),loading:[...document.querySelectorAll('[aria-busy="true"],[role="progressbar"]')].some(visible),appliedState,formFilters};
});}

function captureCaseSearch(page, matches) {
  return page.waitForResponse(matches, { timeout: 30000 }).then(async response => {
    if (!response.ok()) return { response, rows: null };
    try {
      return { response, rows: await response.json() };
    } catch (e) {
      if (/evicted from inspector cache|No resource with given identifier/i.test(String(e?.message || ''))) {
        return { response, rows: null };
      }
      throw e;
    }
  }).then(value => ({ value }), error => ({ error }));
}
async function capturedCaseSearch(pending) {
  const { value, error } = await pending;
  if (error) throw error;
  return value;
}

async function readSearchPage(page,response,{start,total,pageSize,ownerFilter,status,assignee,tag},capturedRows=null){
  if(!response.ok()){
    const body=(await response.text().catch(()=>'' )).slice(0,1600).replace(/\beyJ[A-Za-z0-9._-]{30,}\b/g,'[redacted-token]');
    throw Error(`CASE_SEARCH_REQUEST_FAILED:HTTP_${response.status()}:${body||response.statusText()}`);
  }
  const url=new URL(response.url()),range=`${start}-${start+pageSize}`,observedRange=url.searchParams.get('range'),observedTotal=response.headers()['x-total'];
  if(url.pathname!=='/api/case/_search'||observedRange!==range||Number(observedTotal)!==total)throw Error(`CASE_SEARCH_PAGE_RANGE_NOT_VERIFIED:range=${observedRange||'missing'}/${range}:x-total=${observedTotal||'missing'}/${total}`);
  let rows=capturedRows;
  if(!rows){
    try{
      rows=await response.json();
    }catch(e){
      if(!/evicted from inspector cache|No resource with given identifier/i.test(String(e?.message||'')))throw e;
      const body=response.request().postData()||'{}';
      let fallback=null;
      for(let attempt=0;attempt<3;attempt++){
        fallback=await page.evaluate(async({reqUrl,reqBody})=>{
          const root=document.querySelector('[ng-app]')||document.documentElement;
          const injector=window.angular?.element(root).injector()||window.angular?.element(document.body).injector();
          if(!injector)return {ok:false,error:'ANGULAR_INJECTOR_UNAVAILABLE'};
          try{
            const r=await injector.get('$http').post(reqUrl,JSON.parse(reqBody),{timeout:60000});
            return {ok:true,total:r.headers('x-total'),rows:Array.isArray(r.data)?r.data:null};
          }catch(err){
            return {ok:false,status:Number(err?.status)||0,error:Number(err?.status)?`HTTP_${err.status}`:'READ_REQUEST_FAILED'};
          }
        },{reqUrl:url.pathname+url.search,reqBody:body});
        if(fallback?.ok&&Number(fallback.total)===total&&Array.isArray(fallback.rows))break;
        if(attempt<2)await pause([600,1400][attempt]);
      }
      if(!fallback?.ok||Number(fallback.total)!==total||!Array.isArray(fallback.rows))throw Error(`CASE_SEARCH_FALLBACK_FAILED:${fallback?.error||e.message}`);
      rows=fallback.rows;
    }
  }
  const expected=Math.min(pageSize,Math.max(0,total-start));
  if(!Array.isArray(rows)||rows.length!==expected)throw Error('CASE_SEARCH_PAGE_COUNT_NOT_VERIFIED');
  return rows.map(row=>{
    const tags=Array.isArray(row.tags)?row.tags.map(String):[],fields=row.customFields&&typeof row.customFields==='object'?row.customFields:{};
    const customer=extractCustomer(tags,fields);
    const owner=String(row.owner||'').trim(),caseId=String(row.caseId??'').trim(),title=String(row.title||'').trim(),caseStatus=String(row.status||'').trim(),routeId=String(row._id||'').trim();
    const description=String(row.description||''),severity=Number(row.severity)||null,createdAt=row.createdAt||row._createdAt||null,updatedAt=row.updatedAt||row._updatedAt||null;
    return {caseId,title,customer,owner,assignee:owner.toLowerCase()===ownerFilter?.toLowerCase()?assignee:owner,status:caseStatus,severity,tags,routeId,hasDescription:Boolean(description.trim()),descriptionLength:description.length,createdAt,updatedAt,isAnomaly:isAnomalyCase({title,tags})};
  });
}

async function readIdentity(page){return page.evaluate(()=>{
  const terms=[...document.querySelectorAll('dt')], clean=s=>String(s||'').replace(/[\uE000-\uF8FF\u270f]/g,'').trim();
  const caseFields=document.querySelector('.case-custom-fields'),caseTerms=caseFields?[...caseFields.querySelectorAll('dt')]:[];
  const caseTerm=name=>clean(caseTerms.find(e=>e.textContent.trim()===name)?.nextElementSibling?.innerText);
  const heading=[...document.querySelectorAll('h3')].find(e=>/Case #\s*\d+/.test(e.innerText)),label=heading?.innerText||'';
  const tagsContainer=terms.find(e=>e.textContent.trim()==='Tags')?.nextElementSibling;
  const tags=tagsContainer?[...tagsContainer.querySelectorAll('.label, span[ng-repeat*="tag"], .tag-list span')].map(e=>clean(e.innerText||e.textContent)).filter(Boolean):[];
  const kh=caseTerm('KH')||tags.find(t=>/^kh=/i.test(t))?.replace(/^kh=/i,'').trim()||'';
  const closeLink=[...document.querySelectorAll('a[uib-tooltip="Close case"]')].some(e=>e.getClientRects().length>0);
  const reopenLink=[...document.querySelectorAll('a[uib-tooltip="Reopen case"]')].some(e=>e.getClientRects().length>0);
  return {caseId:label.match(/Case #\s*(\d+)/)?.[1]||null,customer:kh,assignee:clean(terms.find(e=>e.textContent.trim()==='Assignee')?.nextElementSibling?.innerText),status:closeLink&&!reopenLink?'Open':reopenLink&&!closeLink?'Closed':'UNKNOWN'};
});}

const REQUIRED_CLOSE_TASKS=['Phân tích các cảnh báo','Đưa ra các khuyến nghị cho khách hàng'];
const OPEN_TASK_STATUSES=new Set(['Waiting','InProgress']);
const pause=ms=>new Promise(r=>setTimeout(r,ms));
const now=()=>new Date().toISOString();
const groupsOf=(items,size)=>Array.from({length:Math.ceil(items.length/size)},(_,i)=>items.slice(i*size,(i+1)*size));
function pageOrigin(page){try{return new URL(page.url()).origin;}catch{return null;}}
function originMismatchError(page,expectedOrigin,code='THEHIVE_ORIGIN_NOT_VERIFIED'){
  const actualUrl=page?.url?.()||'';
  const actualOrigin=pageOrigin(page);
  const authRedirect=Boolean(actualOrigin&&actualOrigin!==expectedOrigin&&/^https?:$/i.test(new URL(actualUrl).protocol));
  return Object.assign(Error(code),{authRedirect,expectedOrigin,actualOrigin,actualUrl});
}

async function evalWithTimeout(page,fn,arg,timeoutMs=35000){
  let timer;
  try{
    return await Promise.race([
      page.hiveRead ? page.hiveRead(fn.name,arg) : page.evaluate(fn,arg),
      new Promise((_,reject)=>{timer=setTimeout(()=>reject(Object.assign(Error('READ_EVALUATION_TIMEOUT'),{retryable:true})),timeoutMs);})
    ]);
  }finally{
    if(timer)clearTimeout(timer);
  }
}

async function readTheHiveSearch(page,url,query,kind,timeoutMs=45000,compact=false){
  let lastError,lastStatus=null;
  const httpTimeout=Math.max(30000,Math.min(120000,Number(timeoutMs)||45000));
  for(let attempt=0;attempt<3;attempt++){
    try{
      const response=await evalWithTimeout(page,hiveSearchPage,{url,query,kind,httpTimeout,compact},httpTimeout+5000);
      if(response.status===200)return response;
      lastStatus=response.status||null;
      const retryable=response.status<=0||response.status===429||response.status>=500;
      lastError=response.error||`HTTP_${response.status}`;
      if(!retryable)throw Object.assign(Error(lastError),{code:lastError,httpStatus:lastStatus});
    }catch(e){
      lastError=e.code||e.message||'READ_REQUEST_FAILED';
      if(e.httpStatus)lastStatus=e.httpStatus;
      if(/^EDGE_EXTENSION_(?:RESULT_TOO_LARGE|PAIRING_REQUIRED|NOT_CONNECTED|LOGIN_REQUIRED|SITE_PERMISSION_REQUIRED)$/.test(lastError))break;
      if(e.code&&!['READ_REQUEST_FAILED','ANGULAR_INJECTOR_UNAVAILABLE'].includes(e.code))throw e;
    }
    if(attempt<2)await pause([600,1400][attempt]);
  }
  if(page.hiveRead){
    const reason=/^[A-Z_0-9]+$/.test(lastError)?lastError:lastStatus?'HTTP_'+lastStatus:'TRANSPORT_FAILED';
    throw Object.assign(Error('THEHIVE_READ_'+reason),{retryable:true,httpStatus:lastStatus});
  }
  throw Object.assign(Error(`THEHIVE_READ_RETRY_REQUIRED:${lastError}`),{retryable:true,httpStatus:lastStatus});
}

async function readAllTheHiveSearch(page,endpoint,query,kind,{compact=false}={}){
  const rows=[];let total=null;
  const pageSize=page.hiveRead?200:1000;
  for(let start=0;start<100000;start+=pageSize){
    const response=await readTheHiveSearch(page,`${endpoint}?range=${start}-${start+pageSize}`,query,kind,45000,compact);
    const declared=Number(response.total);if(!Number.isInteger(declared)||declared<0)throw Error('THEHIVE_READ_TOTAL_UNVERIFIED');
    if(total===null)total=declared;else if(total!==declared)throw Error('THEHIVE_READ_TOTAL_CHANGED');
    const expected=Math.min(pageSize,Math.max(0,total-start));if(response.rows.length!==expected)throw Object.assign(Error('THEHIVE_READ_PAGE_INCOMPLETE'),{retryable:true});
    rows.push(...response.rows);if(rows.length===total)return rows;
  }
  throw Object.assign(Error('THEHIVE_READ_RESULT_LIMIT'),{retryable:true});
}

async function readAssignee(page,login){
  let lastError;
  for(let attempt=0;attempt<3;attempt++){
    try{
      const user=await evalWithTimeout(page,hiveReadOwner,login);
      if(user&&!user.error)return user;
      lastError=user?.error||'ANGULAR_INJECTOR_UNAVAILABLE';
      if(user?.status&&user.status>0&&user.status!==429&&user.status<500)throw Error(lastError);
    }catch(e){lastError=e.message;if(e.message.startsWith('HTTP_')&&!['HTTP_-1','HTTP_429','HTTP_500','HTTP_502','HTTP_503','HTTP_504'].includes(e.message))throw e;}
    if(attempt<2)await pause([600,1400][attempt]);
  }
  throw Object.assign(Error(`THEHIVE_USER_READ_RETRY_REQUIRED:${lastError}`),{retryable:true});
}

export async function inspectExistingCloseOnly(page,plans,origin){
  if(!origin)throw Error('THEHIVE_ORIGIN_NOT_VERIFIED');
  if(pageOrigin(page)!==origin)throw originMismatchError(page,origin);
  const expected=plans.map(p=>({caseId:String(p.case_id),routeId:String(JSON.parse(p.plan).routeId||'')}));
  if(!expected.length||expected.some(p=>!/^\d+$/.test(p.caseId)||! /^[A-Za-z0-9_-]{8,80}$/.test(p.routeId)))throw Error('PERSISTED_PLAN_IDENTITY_INVALID');
  const cases=[],errors=new Map();
  for(const batch of groupsOf(expected,2)){
    try{const query={query:{_or:batch.map(c=>({_id:c.routeId}))}},found=await readAllTheHiveSearch(page,'/api/case/_search',query,'cases');cases.push(...found);for(const c of batch)if(!found.some(x=>x.routeId===c.routeId))errors.set(c.routeId,'CASE_NOT_FOUND_IN_LIVE_SEARCH');}
    catch(e){for(const c of batch)errors.set(c.routeId,e.message.startsWith('THEHIVE_')?e.message:'CASE_READ_RETRY_REQUIRED');}
    await pause(400);
  }
  const users=new Map();for(const login of [...new Set(cases.map(c=>c.owner).filter(Boolean))]){try{users.set(login,await readAssignee(page,login));}catch(e){users.set(login,{error:e.message});}}
  const tasks=[];
  for(const batch of groupsOf(expected.filter(c=>!errors.has(c.routeId)),2)){
    try{const query={query:{_or:batch.map(c=>({_parent:{_type:'case',_query:{_id:c.routeId}}}))}},found=await readAllTheHiveSearch(page,'/api/case/task/_search',query,'tasks');tasks.push(...found);}
    catch(e){for(const c of batch)errors.set(c.routeId,e.message.startsWith('THEHIVE_')?e.message:'CASE_TASK_READ_RETRY_REQUIRED');}
    await pause(400);
  }
  const tasksByRoute=new Map();for(const task of tasks){if(!tasksByRoute.has(task.routeId))tasksByRoute.set(task.routeId,[]);tasksByRoute.get(task.routeId).push(task);}
  const casesByRoute=new Map(cases.map(c=>[c.routeId,c]));
  return expected.map(p=>({caseId:p.caseId,routeId:p.routeId,caseRecord:casesByRoute.get(p.routeId)||null,tasks:tasksByRoute.get(p.routeId)||[],assignee:users.get(casesByRoute.get(p.routeId)?.owner)||null,error:errors.get(p.routeId)||null}));
}

async function readOneCase(page,routeId){
  const rows=await readAllTheHiveSearch(page,'/api/case/_search',{query:{_id:routeId}},'cases');
  return rows.length===1?rows[0]:null;
}
async function readCaseDetail(page,routeId,timeoutMs=45000){
  let lastError,lastStatus=null;
  const httpTimeout=Math.max(30000,Math.min(120000,Number(timeoutMs)||45000));
  for(let attempt=0;attempt<3;attempt++){
    try{
      const value=await evalWithTimeout(page,async({id,httpTimeout})=>{
        const root=document.querySelector('[ng-app]')||document.documentElement,injector=window.angular?.element(root).injector()||window.angular?.element(document.body).injector();
        if(!injector)return {error:'ANGULAR_INJECTOR_UNAVAILABLE'};
        try{const r=await injector.get('$http').get(`/api/case/${encodeURIComponent(id)}`,{timeout:httpTimeout}),c=r.data;return {routeId:String(c?._id||''),caseId:String(c?.caseId??''),title:String(c?.title||''),status:String(c?.status||''),severity:Number(c?.severity),owner:String(c?.owner||''),customer:String(c?.customFields?.kH?.string||c?.tags?.find?.(x=>/^kh=/i.test(String(x)))?.replace(/^kh=/i,'')||'').trim().toLowerCase(),tags:Array.isArray(c?.tags)?c.tags.map(String):[],resolutionStatus:String(c?.resolutionStatus||''),summary:String(c?.summary||''),description:String(c?.description||''),updatedAt:c?._updatedAt||c?.updatedAt||null};}catch(e){return {error:Number(e.status)?`HTTP_${e.status}`:'READ_REQUEST_FAILED',status:Number(e.status)||0};}
      },{id:routeId,httpTimeout},httpTimeout+5000);
      if(!value.error)return value;
      lastStatus=value.status||null;
      lastError=value.error;if(value.status&&value.status>0&&value.status!==429&&value.status<500)throw Object.assign(Error(value.error),{httpStatus:lastStatus});
    }catch(e){lastError=e.message;if(e.httpStatus)lastStatus=e.httpStatus;if(e.message.startsWith('HTTP_')&&!['HTTP_-1','HTTP_429','HTTP_500','HTTP_502','HTTP_503','HTTP_504'].includes(e.message))throw e;}
    if(attempt<2)await pause([600,1400][attempt]);
  }
  throw Object.assign(Error(`THEHIVE_CASE_READ_RETRY_REQUIRED:${lastError}`),{retryable:true,httpStatus:lastStatus});
}
async function readOneCaseTasks(page,routeId){
  return readAllTheHiveSearch(page,'/api/case/task/_search',{query:{_parent:{_type:'case',_query:{_id:routeId}}}},'tasks');
}
async function readClosedIdentity(page,plan,origin,options={}){
  if(new URL(page.url()).origin!==origin)throw Error('CLOSE_READBACK_ORIGIN_MISMATCH');
  await loadCasePage(page,plan,origin,'details',{...options,requireMetadata:true});
  return readIdentity(page);
}
const reviewError=code=>Object.assign(Error(code),{review:true});
const ineligibleError=code=>Object.assign(Error(code),{ineligible:true});
const taskKey=t=>`${t.id}\u0000${t.title}\u0000${t.group}`;

async function setSeverityMediumBeforeClose(page,plan,caseRecord){
  const before=Number(caseRecord.severity),policy=plan.severityPolicy;
  if(plan.action==='UPDATE_FIELDS'&&!policy)return {severityBeforeClose:before,severityAfterAdjustment:before,severityChanged:false};
  const target=Number(policy?.target);
  if(!policy||![1,2,3,4].includes(target)||!Array.isArray(policy.from)||!Array.isArray(policy.unchanged))throw reviewError('SEVERITY_POLICY_NOT_IN_PLAN');
  if(policy.unchanged.includes(before))return {severityBeforeClose:before,severityAfterAdjustment:before,severityChanged:false};
  if(!policy.from.includes(before))throw reviewError('CASE_SEVERITY_UNRECOGNIZED');
  const opened=await page.evaluate(()=>{const label=[...document.querySelectorAll('dt')].find(e=>e.textContent.trim()==='Severity'),anchor=label?.nextElementSibling?.querySelector('a');if(!anchor||!anchor.getClientRects().length)return false;anchor.click();return true;});
  if(!opened)throw reviewError('CASE_SEVERITY_CONTROL_NOT_AVAILABLE');
  const option=page.locator(`severity[on-update*="severity"] span[ng-click="update(${target})"]`).filter({visible:true});
  if(await option.count()!==1)throw reviewError('TARGET_SEVERITY_OPTION_NOT_UNIQUE');
  try{await option.click({timeout:15000});}catch{}
  let last=null,attempt=0;const deadline=Date.now()+60000;
  while(Date.now()<deadline){
    try{
      last=await readCaseDetail(page,plan.routeId);
      if(last.severity===target){
        if(last.caseId!==String(plan.caseId)||last.customer!==String(plan.customer).toLowerCase()||last.owner!==String(plan.ownerLogin)||last.status!=='Open')throw Object.assign(Error('CASE_IDENTITY_CHANGED_AFTER_SEVERITY_UPDATE'),{review:true});
        return {severityBeforeClose:before,severityAfterAdjustment:target,severityChanged:true};
      }
    }catch(e){last={error:e.message};}
    attempt++;await pause(Math.min(5000,700*2**Math.min(attempt,3)));
  }
  throw Object.assign(Error(`SEVERITY_UPDATE_READBACK_UNRESOLVED:${last?.error||last?.severity||'unknown'}`),{uncertain:true});
}

export async function setSeverityOnly(page,plan,origin,beforeMutation=async()=>{}){
  await loadCasePage(page,plan,origin,'details',{requireMetadata:true});
  const [identity,c]=await Promise.all([readIdentity(page),readCaseDetail(page,plan.routeId)]);
  if(c.routeId!==plan.routeId||String(c.caseId)!==String(plan.caseId)||identity.caseId!==String(plan.caseId))throw reviewError('CASE_IDENTITY_CHANGED');
  if(c.customer.toLowerCase()!==String(plan.customer).toLowerCase()||identity.customer.toLowerCase()!==String(plan.customer).toLowerCase())throw ineligibleError('CASE_CUSTOMER_IDENTITY_MISMATCH');
  if(!String(identity.assignee||'').trim()||c.owner!==plan.ownerLogin)throw ineligibleError('CASE_ASSIGNEE_IDENTITY_MISMATCH');
  if(c.title!==plan.title)throw reviewError('CASE_TITLE_CHANGED');
  if(c.status!=='Open'||identity.status!=='Open')throw ineligibleError('CASE_NOT_OPEN');
  const target=Number(plan.severityPolicy?.target);
  if(![1,2,3,4].includes(target))throw reviewError('SEVERITY_POLICY_NOT_IN_PLAN');
  if(Number(c.severity)!==target)await beforeMutation();
  const severityResult=await setSeverityMediumBeforeClose(page,plan,c);
  return {verified:true,state:'SEVERITY_UPDATED',caseId:plan.caseId,customer:plan.customer,status:c.status,...severityResult,observedAt:now()};
}

async function verifyClosedReadback(page,plan,origin){
  const expectedTasks=Array.isArray(plan.taskSnapshot)?plan.taskSnapshot:[];
  const expectedOpen=new Map((plan.nativeCloseTasks||[]).map(t=>[String(t.id),t]));
  const started=Date.now();
  const maxHardMs=180000;
  let hardDeadline=started+120000;let stallDeadline=started+75000;let last=null;
  while(Date.now()<hardDeadline&&Date.now()<stallDeadline){
    const pendingHttp=await page.evaluate(()=>{try{const root=document.querySelector('[ng-app]')||document.body;return window.angular?.element(root)?.injector?.()?.get('$http')?.pendingRequests?.length||0;}catch{return 0;}}).catch(()=>0);
    if(pendingHttp>0){
      stallDeadline=Math.max(stallDeadline,Date.now()+25000);
      hardDeadline=Math.min(started+maxHardMs,Math.max(hardDeadline,Date.now()+25000));
    }
    try{
      if(new URL(page.url()).origin!==origin)throw Error('CLOSE_READBACK_ORIGIN_MISMATCH');
      const [c,tasks]=await Promise.all([readCaseDetail(page,plan.routeId),readOneCaseTasks(page,plan.routeId)]);
      last={c,tasks};
      if(!c||String(c.caseId)!==String(plan.caseId))throw Object.assign(Error('CLOSE_READBACK_CASE_ID_MISMATCH'),{uncertain:true});
      if(c.customer.toLowerCase()!==String(plan.customer).toLowerCase())throw Object.assign(Error('CLOSE_READBACK_CUSTOMER_MISMATCH'),{uncertain:true});
      if(c.status==='Closed'||c.status==='Resolved'){
        const current=new Map(tasks.map(t=>[String(t.id),t]));
        const taskEffectsVerified=[...expectedOpen.keys()].every(id=>current.get(id)?.status==='Cancel');
        const noUnplannedOpen=tasks.every(t=>!OPEN_TASK_STATUSES.has(t.status)||expectedOpen.has(String(t.id)));
        const completedByPlan=new Set((plan.requiredTasks||[]).filter(t=>['Waiting','InProgress'].includes(t.status)&&t.effect==='COMPLETE_BEFORE_CLOSE').map(t=>String(t.id)));
        const snapshotPreserved=expectedTasks.every(t=>{const id=String(t.id),after=current.get(id);if(!after)return false;if(OPEN_TASK_STATUSES.has(t.status))return completedByPlan.has(id)?after.status==='Completed':expectedOpen.has(id)&&after.status==='Cancel';return after.status===t.status;});
        const ownerMatch=[plan.ownerLogin,plan.assignee].some(v=>String(v||'').trim().toLowerCase()===String(c.owner||'').trim().toLowerCase());
        const resolutionOk=normalizeResolutionStatus(c.resolutionStatus)===normalizeResolutionStatus(plan.classification);
        if(taskEffectsVerified&&noUnplannedOpen&&snapshotPreserved&&ownerMatch&&resolutionOk&&c.summary===plan.closeSummary){
          return {verified:true,state:'CLOSED_VERIFIED',caseId:plan.caseId,customer:plan.customer,resolutionStatus:c.resolutionStatus,classification:plan.classification,closeSummary:c.summary,completedRequiredTasks:(plan.requiredTasks||[]).filter(t=>t.status==='Completed').length,cancelledNativeCloseTasks:expectedOpen.size,severity:c.severity,observedAt:new Date().toISOString()};
        }
      }
    }catch(e){last={error:e.message};}
    await pause(1200);
  }
  return {verified:false,last};
}

export async function batchInspectCases(page,cases,origin){
  if(!origin)throw Error('THEHIVE_ORIGIN_NOT_VERIFIED');
  if(pageOrigin(page)!==origin)throw originMismatchError(page,origin);
  const expected=(cases||[]).map(c=>({caseId:String(c.caseId),routeId:String(c.routeId||'')}));
  if(!expected.length||expected.some(p=>!/^\d+$/.test(p.caseId)||!/^[A-Za-z0-9_-]{8,80}$/.test(p.routeId)))throw Error('CASE_IDENTITY_INVALID');
  const foundCases=[],errors=new Map();
  for(const batch of groupsOf(expected,25)){
    try{
      const query={query:{_or:batch.map(c=>({_id:c.routeId}))}};
      const found=await readAllTheHiveSearch(page,'/api/case/_search',query,'cases');
      foundCases.push(...found);
      for(const c of batch)if(!found.some(x=>x.routeId===c.routeId))errors.set(c.routeId,'CASE_NOT_FOUND_IN_LIVE_SEARCH');
    }catch(e){
      for(const c of batch)errors.set(c.routeId,e.message.startsWith('THEHIVE_')?e.message:'CASE_READ_RETRY_REQUIRED');
    }
    await pause(150);
  }
  const users=new Map();
  for(const login of [...new Set(foundCases.map(c=>c.owner).filter(Boolean))]){
    try{users.set(login,await readAssignee(page,login));}catch(e){users.set(login,{error:e.message});}
  }
  const tasks=[];
  for(const batch of groupsOf(expected.filter(c=>!errors.has(c.routeId)),2)){
    try{
      const query={query:{_or:batch.map(c=>({_parent:{_type:'case',_query:{_id:c.routeId}}}))}};
      const found=await readAllTheHiveSearch(page,'/api/case/task/_search',query,'tasks');
      tasks.push(...found);
    }catch(e){
      for(const c of batch)errors.set(c.routeId,e.message.startsWith('THEHIVE_')?e.message:'CASE_TASK_READ_RETRY_REQUIRED');
    }
    await pause(50);
  }
  const tasksByRoute=new Map();
  for(const task of tasks){if(!tasksByRoute.has(task.routeId))tasksByRoute.set(task.routeId,[]);tasksByRoute.get(task.routeId).push(task);}
  const casesByRoute=new Map(foundCases.map(c=>[c.routeId,c]));
  return expected.map(p=>({caseId:p.caseId,routeId:p.routeId,caseRecord:casesByRoute.get(p.routeId)||null,tasks:tasksByRoute.get(p.routeId)||[],assignee:users.get(casesByRoute.get(p.routeId)?.owner)||null,error:errors.get(p.routeId)||null}));
}

async function hasAngularHttp(page){
  if(page.hiveRead)return page.hiveRead('ready');
  return page.evaluate(()=>{
    const root=document.querySelector('[ng-app]')||document.documentElement;
    const injector=window.angular?.element(root)?.injector?.()||window.angular?.element(document.body)?.injector?.();
    return Boolean(injector&&typeof injector.get('$http')?.post==='function');
  }).catch(()=>false);
}

async function resolveOwnerLoginApi(page,assignee){
  const raw=String(assignee||'').trim();
  if(!raw)return null;
  const rows=await evalWithTimeout(page,hiveResolveOwner,raw);
  const exact=rows.filter(u=>u.name.toLowerCase()===raw.toLowerCase()||u.id.toLowerCase()===raw.toLowerCase());
  if(exact.length===1)return exact[0];
  if(rows.length===1)return rows[0];
  throw Error(`ASSIGNEE_NOT_UNIQUELY_RESOLVED:${raw}`);
}

function buildSearchClauses({statuses=[],owners=[],severities=[],tags=[]}){
  const clauses=[];
  if(statuses.length===1)clauses.push({_field:'status',_value:statuses[0]});
  else if(statuses.length>1)clauses.push({_or:statuses.map(v=>({_field:'status',_value:v}))});
  if(owners.length===1)clauses.push({_field:'owner',_value:owners[0]});
  else if(owners.length>1)clauses.push({_or:owners.map(v=>({_field:'owner',_value:v}))});
  if(severities.length===1)clauses.push({_field:'severity',_value:severities[0]});
  else if(severities.length>1)clauses.push({_or:severities.map(v=>({_field:'severity',_value:v}))});
  for(const t of tags)clauses.push({_field:'tags',_value:t});
  if(!clauses.length)return {query:{}};
  return {query:clauses.length===1?clauses[0]:{_and:clauses}};
}

function formatApiCaseRows(rows,{assigneeByOwner=new Map(),excludeAnomaly=false}={}){
  const cases=[],exclusions=[],excludedByReason={};
  const exclude=(c,reason)=>{
    excludedByReason[reason]=(excludedByReason[reason]||0)+1;
    exclusions.push({caseId:c.caseId,routeId:c.routeId,reason});
  };
  const seen=new Set();
  for(const row of rows){
    const caseId=String(row.caseId??'').trim();
    if(!caseId||seen.has(caseId))continue;
    seen.add(caseId);
    const owner=String(row.owner||'').trim();
    const assigneeName=assigneeByOwner.get(owner)||owner;
    const c={
      caseId,
      title:String(row.title||'').trim(),
      customer:String(row.customer||'').trim().toLowerCase(),
      owner,
      assignee:assigneeName,
      status:String(row.status||'').trim(),
      severity:Number(row.severity)||null,

      tags:Array.isArray(row.tags)?row.tags.map(String):[],
      routeId:String(row.routeId||'').trim(),
      resolutionStatus:String(row.resolutionStatus||'').trim(),
      summary:String(row.summary||''),
      hasDescription:Boolean(String(row.description||'').trim()),
      descriptionLength:String(row.description||'').length,
      createdAt:row.createdAt||null,
      updatedAt:row.updatedAt||null,
      isAnomaly:isAnomalyCase({title:row.title,tags:row.tags})
    };
    if(!c.caseId||!c.title||!c.customer||!c.routeId){exclude(c,'CASE_CUSTOMER_OR_TITLE_UNVERIFIED');continue;}
    if(excludeAnomaly&&isAnomalyCase(c)){exclude(c,'ANOMALY_CASE_SKIPPED');continue;}
    cases.push(c);
  }
  return {cases,exclusions,excludedByReason};
}

export async function discoverFromCurrentTab(page,{origin,excludeAnomaly=false}){
  if(!origin)throw Error('THEHIVE_ORIGIN_NOT_VERIFIED');
  if(pageOrigin(page)!==origin)throw originMismatchError(page,origin);
  const state=await readList(page);
  if(!state.heading)throw Error('CURRENT_TAB_NOT_THEHIVE_CASES_LIST');
  const headingMatch=state.heading.match(/List of cases\s*\((\d+)(?:\s+of\s+(\d+))?\)/i);
  const headingTotal=headingMatch?Number(headingMatch[1]):null;
  if(!Number.isInteger(headingTotal)||headingTotal<0)throw Error('CURRENT_TAB_TOTAL_UNVERIFIED');
  const f=state.appliedState||{};
  if(headingTotal===0){
    return {
      discoveryStatus:'COMPLETE',cases:[],total:0,eligible:0,exclusions:[],excludedByReason:{},
      duplicateRows:0,pagesRead:1,pageCount:1,pageSize:state.pageSize||100,lastRangeEnd:0,pageCheckpoints:[],
      filters:f,discoverySource:'current-tab-view'
    };
  }
  const canUseAngular=await hasAngularHttp(page);
  if(!canUseAngular)throw Error('ANGULAR_INJECTOR_UNAVAILABLE');
  const statuses=parseListValues(f.status);
  const owners=parseListValues(f.owner);
  const severities=parseListValues(f.severity).map(s=>SEVERITY_TEXT_TO_NUM[s.toLowerCase()]).filter(Boolean);
  const tags=parseListValues(f.tags);
  const knownKeys=new Set(['status','owner','severity','tags']);
  const hasUnmappedFilters=Object.keys(f).some(k=>!knownKeys.has(k));
  let rawRows=[];
  if(!hasUnmappedFilters&&Object.keys(f).length>0){
    const query=buildSearchClauses({statuses,owners,severities,tags});
    rawRows=await readAllTheHiveSearch(page,'/api/case/_search',query,'cases');
  }
  if(rawRows.length!==headingTotal){
    const visibleRouteIds=(state.items||[]).map(it=>it.routeId).filter(id=>/^[A-Za-z0-9_-]{8,80}$/.test(String(id||'')));
    if(visibleRouteIds.length===headingTotal){
      rawRows=[];
      for(const batch of groupsOf(visibleRouteIds,50)){
        const found=await readAllTheHiveSearch(page,'/api/case/_search',{query:{_or:batch.map(id=>({_id:id}))}},'cases');
        rawRows.push(...found);
      }
    }else if(!rawRows.length){
      throw Error(`CURRENT_TAB_SCOPE_MISMATCH:heading=${headingTotal}:visible=${visibleRouteIds.length}:filters=${JSON.stringify(f)}`);
    }
  }
  const assigneeByOwner=new Map();
  for(const login of [...new Set(rawRows.map(r=>r.owner).filter(Boolean))]){
    try{const u=await readAssignee(page,login);if(u?.name)assigneeByOwner.set(login,u.name);}catch{}
  }
  const formatted=formatApiCaseRows(rawRows,{assigneeByOwner,excludeAnomaly});
  return {
    discoveryStatus:'COMPLETE',
    cases:formatted.cases,
    total:headingTotal,
    eligible:formatted.cases.length,
    exclusions:formatted.exclusions,
    excludedByReason:formatted.excludedByReason,
    duplicateRows:0,
    pagesRead:1,
    pageCount:1,
    pageSize:state.pageSize||100,
    lastRangeEnd:rawRows.length,
    pageCheckpoints:[],
    filters:f,
    discoverySource:'current-tab-api'
  };
}

export async function discoverByFiltersApi(page,{origin,status,assignee,tag,customer,severity,caseIds=null,excludeAnomaly=false,compact=false}){
  if(!origin)throw Error('THEHIVE_ORIGIN_NOT_VERIFIED');
  if(pageOrigin(page)!==origin)await page.goto(`${origin}/index.html#!/cases`,{waitUntil:'domcontentloaded',timeout:60000});
  if(pageOrigin(page)!==origin)throw originMismatchError(page,origin);
  if(!page.hiveRead)await page.waitForFunction(()=>Boolean(window.angular?.element(document.querySelector('[ng-app]')||document.documentElement)?.injector?.()?.get?.('$http')),null,{timeout:15000}).catch(()=>{});
  const canUseAngular=await hasAngularHttp(page);
  if(!canUseAngular){
    if(page.hiveRead)throw Error('ANGULAR_INJECTOR_UNAVAILABLE');
    return discoverCloseOnly(page,{origin,status,assignee,tag,customer,excludeAnomaly});
  }
  const explicitIds=parseListValues(caseIds).filter(id=>/^\d+$/.test(id));
  const statuses=parseListValues(status).filter(v=>v.toUpperCase()!=='ALL');
  const severities=parseListValues(severity).filter(v=>v.toUpperCase()!=='ALL').map(s=>SEVERITY_TEXT_TO_NUM[s.toLowerCase()]).filter(Boolean);
  const tags=[];
  const normCust=customer&&String(customer).trim().toUpperCase()!=='ALL'?String(customer).trim():null;
  if(normCust)tags.push(`kh=${normCust}`);
  for(const t of parseListValues(tag).filter(v=>v.toUpperCase()!=='ALL'))tags.push(t);
  const owners=[];
  const assigneeByOwner=new Map();
  if(assignee&&String(assignee).trim().toUpperCase()!=='ALL'){
    const resolved=await resolveOwnerLoginApi(page,assignee);
    owners.push(resolved.id);
    if(resolved.name)assigneeByOwner.set(resolved.id,resolved.name);
  }
  let rawRows=[];
  if(explicitIds.length){
    for(const batch of groupsOf(explicitIds,50)){
      const found=await readAllTheHiveSearch(page,'/api/case/_search',{query:{_or:batch.map(id=>({_field:'caseId',_value:Number(id)}))}},'cases');
      rawRows.push(...found);
    }
  }else{
    const query=buildSearchClauses({statuses,owners,severities,tags});
    rawRows=await readAllTheHiveSearch(page,'/api/case/_search',query,'cases',{compact});
  }
  for(const login of [...new Set(rawRows.map(r=>r.owner).filter(Boolean))]){
    if(assigneeByOwner.has(login))continue;
    try{const u=await readAssignee(page,login);if(u?.name)assigneeByOwner.set(login,u.name);}catch{}
  }
  const formatted=formatApiCaseRows(rawRows,{assigneeByOwner,excludeAnomaly});
  return {
    discoveryStatus:'COMPLETE',
    cases:formatted.cases,
    total:rawRows.length,
    eligible:formatted.cases.length,
    exclusions:formatted.exclusions,
    excludedByReason:formatted.excludedByReason,
    duplicateRows:0,
    pagesRead:1,
    pageCount:1,
    pageSize:100,
    lastRangeEnd:rawRows.length,
    pageCheckpoints:[],
    filters:{status:statuses.join(',')||undefined,assignee:assignee||undefined,tag:tag||undefined,customer:customer||'ALL',severity:severities.join(',')||undefined,caseIds:explicitIds.length?explicitIds:undefined},
    discoverySource:'native-angular-http'
  };
}

export async function syncCasesListTab(page,origin){
  if(!origin)throw Error('THEHIVE_ORIGIN_NOT_VERIFIED');
  if(pageOrigin(page)!==origin)throw originMismatchError(page,origin);
  const before=await readList(page);
  if(!before.heading)throw Error('SYNC_TAB_NOT_THEHIVE_CASES_LIST');
  const apply=page.getByRole('button',{name:'Apply filters',exact:true}).filter({visible:true}).first();
  if(await apply.count()===1){
    const searchPromise=captureCaseSearch(page,r=>{try{const u=new URL(r.url());return u.origin===origin&&u.pathname==='/api/case/_search'&&r.request().method()==='POST';}catch{return false;}});
    await apply.click({timeout:10000,force:true});
    await searchPromise.catch(()=>{});
    await pause(500);
    const after=await readList(page);
    return {synced:true,method:'apply_filters',headingBefore:before.heading,headingAfter:after.heading,appliedState:after.appliedState,visibleRows:after.items.length};
  }
  await page.reload({waitUntil:'domcontentloaded',timeout:60000});
  await page.waitForFunction(()=>[...document.querySelectorAll('h3')].some(h=>/List of cases\s*\(/i.test(h.innerText||'')),null,{timeout:30000});
  const after=await readList(page);
  return {synced:true,method:'reload',headingBefore:before.heading,headingAfter:after.heading,appliedState:after.appliedState,visibleRows:after.items.length};
}

export async function discoverCloseOnly(page,{origin,status,assignee,tag,customer,excludeAnomaly=false,resumeCheckpoint=null,onPageVerified=null}){
  if(!origin)throw Error('THEHIVE_ORIGIN_NOT_VERIFIED');
  const listUrl=`${origin}/index.html#!/cases`;
  const currentOrigin=pageOrigin(page);
  const currentUrl=currentOrigin?new URL(page.url()):null;
  const alreadyOnCases=Boolean(currentUrl&&currentUrl.origin===origin&&currentUrl.pathname==='/index.html'&&currentUrl.hash==='#!/cases');
  // Reuse the authenticated Cases SPA when it is already open. Reloading this
  // page waits for a second DOMContentLoaded and can time out even though the
  // existing list and filter controls are fully rendered.
  if(!alreadyOnCases)await page.goto(listUrl,{waitUntil:'domcontentloaded',timeout:60000});
  if(pageOrigin(page)!==origin)throw originMismatchError(page,origin);
  try{
    await page.waitForFunction(()=>[...document.querySelectorAll('h3')].some(h=>/List of cases\s*\(/i.test(h.innerText||'')),null,{timeout:60000});
  }catch(e){
    if(pageOrigin(page)!==origin)throw originMismatchError(page,origin);
    throw e;
  }
  const form=page.locator('form[name="filtersForm"]');
  if(!(await form.isVisible().catch(()=>false))){
    const filter=page.getByRole('button',{name:'Filters',exact:true}).filter({visible:true}).first();
    await filter.waitFor({state:'visible',timeout:30000}).catch(()=>{});
    if(await filter.count()!==1)throw Error('FILTERS_BUTTON_NOT_VISIBLE');
    await filter.click({force:true});
  }
  await form.waitFor({state:'visible',timeout:8000});
  const normFilter = v => (!v || String(v).trim().toUpperCase() === 'ALL') ? null : String(v).trim();
  status = normFilter(status);
  assignee = normFilter(assignee);
  tag = normFilter(tag);
  customer = normFilter(customer) || 'ALL';
  let existingState=await readList(page),f=existingState.appliedState;
  const wantStatus=status?status.toLowerCase():null,wantTag=tag?tag.toLowerCase():null,wantCustomer=customer&&customer.toLowerCase()!=='all'?`kh=${customer.toLowerCase()}`:null;
  const expectedTags=[wantCustomer,wantTag].filter(Boolean).sort(),actualTags=(f.tags||[]).map(t=>t.toLowerCase()).sort();
  const expectedFilterKeys=[...(wantStatus?['status']:[]),...(assignee?['owner']:[]),...(expectedTags.length?['tags']:[])].sort();
  const actualFilterKeys=Object.keys(f).sort();
  const alreadyScoped=JSON.stringify(actualFilterKeys)===JSON.stringify(expectedFilterKeys)&&(!wantStatus||(f.status?.length===1&&f.status[0].toLowerCase()===wantStatus))&&(!assignee&&(f.owner||[]).length===0||Boolean(assignee&&f.owner?.length===1&&existingState.formFilters?.owner?.length===1&&existingState.formFilters.owner[0].toLowerCase()===assignee.toLowerCase()))&&JSON.stringify(actualTags)===JSON.stringify(expectedTags);
  const rebuildFilters=!alreadyScoped;
  if(rebuildFilters){
    // Clear the applied filter chips through TheHive's own control when the
    // current view contains an unrequested filter (for example tlp: Red), and
    // rebuild even an already-correct scope so the captured response is tied
    // to this explicit Apply action rather than a stale background response.
    if(Object.keys(f).length){
      const appliedRemoves=page.locator('li.filter-item').filter({visible:true}).locator('a[ng-click*="removeFilter"]');
      for(let i=0;i<25;i++){
        const before=await appliedRemoves.count();if(!before)break;
        // TheHive's Angular filter chips re-render while removing a filter;
        // target the observed visible native remove control and verify its
        // disappearance instead of waiting for a perpetual stability window.
        await appliedRemoves.first().click({timeout:8000,force:true});
        for(let j=0;j<30&&await appliedRemoves.count()>=before;j++)await pause(100);
        if(await appliedRemoves.count()>=before)throw Error('APPLIED_FILTER_REMOVE_NOT_VERIFIED');
      }
      if(await appliedRemoves.count())throw Error('APPLIED_FILTER_REMOVE_NOT_VERIFIED');
      let cleared=false;for(let i=0;i<80;i++){existingState=await readList(page);f=existingState.appliedState;if(!Object.keys(f).length){cleared=true;break;}await pause(250);}
      if(!cleared)throw Error('FILTER_CLEAR_NOT_VERIFIED');
    }
    for(const model of [STATUS,TAGS,OWNER,'$vm.uiSrv.activeFilters.severity.value']){
      const chips=page.locator(`tags-input[ng-model="${model}"] .tag-item a.remove-button`);
      for(let i=0;i<25;i++){
        if(!await chips.count())break;
        const before=await chips.count();
        await chips.first().click({timeout:5000,force:true}).catch(()=>{});
        for(let j=0;j<20&&await chips.count()>=before;j++)await new Promise(r=>setTimeout(r,100));
        if(await chips.count()>=before)throw Error('FILTER_CLEAR_NOT_VERIFIED');
      }
      if(await chips.count())throw Error('FILTER_CLEAR_NOT_VERIFIED');
    }
    for(const selector of ['input[ng-model="$vm.uiSrv.activeFilters.keyword.value"]','input[ng-model="$vm.uiSrv.activeFilters.title.value"]','input[placeholder="from"]','input[placeholder="to"]']){const field=page.locator(selector).filter({visible:true}).first();if(await field.count()&&await field.inputValue())await field.fill('');}
    if(status)await choose(page,STATUS,status,'STATUS_AUTOCOMPLETE_NOT_VERIFIED');
    const customerChip=customer&&customer.toLowerCase()!=='all'?`kh=${customer}`:null;
    if(customerChip)await choose(page,TAGS,customerChip,'CUSTOMER_AUTOCOMPLETE_NOT_VERIFIED');
    if(tag){
      try {
        await choose(page,TAGS,tag,'TAG_AUTOCOMPLETE_NOT_VERIFIED',customerChip?[customerChip]:[]);
      } catch(error) {
        if(error.message!=='TAG_AUTOCOMPLETE_UNAVAILABLE')throw error;
        const listing=await discoverCloseOnly(page,{origin,status,assignee,customer,excludeAnomaly});
        const cases=listing.cases.filter(c=>c.tags.some(t=>t.toLowerCase()===wantTag));
        const excluded=listing.cases.length-cases.length;
        return {...listing,cases,eligible:cases.length,
          exclusions:[...listing.exclusions,...listing.cases.filter(c=>!c.tags.some(t=>t.toLowerCase()===wantTag))
            .map(c=>({caseId:c.caseId,routeId:c.routeId,reason:'TAG_READBACK_MISMATCH'}))],
          excludedByReason:{...listing.excludedByReason,TAG_READBACK_MISMATCH:excluded},
          filters:{status,assignee,tag,customer},discoverySource:'tag-verified-from-shared-listing'};
      }
    }
    if(assignee)await choose(page,OWNER,assignee,'ASSIGNEE_AUTOCOMPLETE_NOT_VERIFIED');
  }
  const pageSize=(await readList(page)).pageSize;
  const apply=page.getByRole('button',{name:'Apply filters',exact:true}).filter({visible:true}).first();if(await apply.count()!==1)throw Error('APPLY_FILTERS_NOT_VISIBLE');
  const caseSearchResponse=r=>{try{const u=new URL(r.url());return u.origin===origin&&u.pathname==='/api/case/_search'&&r.request().method()==='POST';}catch{return false;}};
  let state,total,lastTotal=null,stableTotal=0,firstResponse=null,firstRows=null,lastResponseError=null;
  for(let attempt=0;attempt<2&&!firstResponse;attempt++){
    const responsePromise=captureCaseSearch(page,caseSearchResponse);
    await apply.click({timeout:10000,force:true});const capture=await responsePromise;if(capture.value)({response:firstResponse,rows:firstRows}=capture.value);else if(capture.error?.name!=='TimeoutError')throw capture.error;
    if(!firstResponse){state=await readList(page);lastResponseError=`FIRST_PAGE_QUERY_TIMEOUT:${state.heading||'heading unavailable'}:${state.loading?'loading':'idle'}`;if(attempt===0&&state.heading&&state.appliedState&&Object.keys(state.appliedState).length)await pause(1000);else break;}
  }
  if(!firstResponse)throw Object.assign(Error(lastResponseError||'FIRST_PAGE_QUERY_NOT_OBSERVED'),{retryable:true});
  const firstRange=new URL(firstResponse.url()).searchParams.get('range');
  if(firstRange!==`0-${pageSize}`){
    const first=page.locator('ul.pagination li.pagination-first:not(.disabled) a, .pagination li.pagination-first:not(.disabled) a').filter({visible:true}).first();
    if(!await first.count())throw Error('CASE_LIST_FIRST_PAGE_UNAVAILABLE');
    const firstPromise=captureCaseSearch(page,r=>caseSearchResponse(r)&&new URL(r.url()).searchParams.get('range')===`0-${pageSize}`);
    await first.click({force:true});({response:firstResponse,rows:firstRows}=await capturedCaseSearch(firstPromise));
  }
  if(!firstResponse.ok()){const body=(await firstResponse.text().catch(()=>'' )).slice(0,1600);throw Error(`CASE_SEARCH_REQUEST_FAILED:HTTP_${firstResponse.status()}:${body||firstResponse.statusText()}`);}
  const responseTotal=Number(firstResponse.headers()['x-total']);
  if(!Number.isInteger(responseTotal)||responseTotal<0)throw Error(`CASE_SEARCH_TOTAL_UNVERIFIED:${firstResponse.headers()['x-total']||'missing'}`);
  for(let i=0;i<120;i++){state=await readList(page);const heading=state.heading.match(/List of cases\s*\((\d+)(?:\s+of\s+(\d+))?\)/i),f=state.appliedState;total=Number(heading?.[1]);const exactKeys=JSON.stringify(Object.keys(f).sort())===JSON.stringify(expectedFilterKeys);const rowsReady=state.items.length===Math.min(pageSize,responseTotal);const ready=!state.loading&&heading&&total===responseTotal&&rowsReady&&Number.isInteger(total)&&total>=0&&exactKeys&&(!wantStatus||f.status?.[0]?.toLowerCase()===wantStatus)&&(!assignee||f.owner?.length===1&&state.formFilters?.owner?.length===1&&state.formFilters.owner[0].toLowerCase()===assignee.toLowerCase())&&JSON.stringify((f.tags||[]).map(t=>t.toLowerCase()).sort())===JSON.stringify(expectedTags);if(ready&&total===lastTotal)stableTotal++;else stableTotal=0;lastTotal=total;if(stableTotal>=2)break;await pause(250);}
  const applied=state?.appliedState;if(stableTotal<2)throw Object.assign(Error(`CASE_SEARCH_UI_NOT_ALIGNED:apiTotal=${responseTotal}:heading=${state?.heading||'missing'}:rows=${state?.items?.length??'unknown'}:loading=${Boolean(state?.loading)}:filters=${JSON.stringify(state?.appliedState||{})}:formFilters=${JSON.stringify(state?.formFilters||{})}`),{retryable:true});
  if(!Number.isInteger(total)||(wantStatus&&applied?.status?.[0]?.toLowerCase()!==wantStatus)||(assignee&&applied?.owner?.length!==1)||(wantTag&&!applied?.tags?.some(t=>t.toLowerCase()===wantTag)))throw Error('FILTER_RESULT_SCOPE_NOT_VERIFIED');
  const ownerFilter=applied.owner?.[0]||'',all=new Map();
  let rowOccurrences=0,duplicateRows=0,unreadableRows=0,pagesRead=0,lastRangeEnd=0;
  const pageCheckpoints=[];
  const pageCount=Math.max(1,Math.ceil(total/pageSize));
  const buildDiscoverySnapshot=({complete=false,blocker=null}={})=>{
    const cases=[],exclusions=[],excludedByReason={};
    const exclude=(c,reason)=>{
      excludedByReason[reason]=(excludedByReason[reason]||0)+1;
      exclusions.push({caseId:c.caseId,routeId:c.routeId,reason});
    };
    for(const c of all.values()){
      if(!c.caseId||!c.title||!c.customer||!c.routeId){exclude(c,'CASE_CUSTOMER_OR_TITLE_UNVERIFIED');continue;}
      if(excludeAnomaly&&isAnomalyCase(c)){exclude(c,'ANOMALY_CASE_SKIPPED');continue;}
      if(assignee&&c.assignee!==assignee){exclude(c,'ASSIGNEE_READBACK_MISMATCH');continue;}
      if(status&&c.status.toLowerCase()!==status.toLowerCase()){exclude(c,'STATUS_READBACK_MISMATCH');continue;}
      if(tag&&!c.tags.some(t=>t.toLowerCase()===tag.toLowerCase())){exclude(c,'TAG_READBACK_MISMATCH');continue;}
      if(wantCustomer&&c.customer!==customer.toLowerCase()){exclude(c,'CUSTOMER_READBACK_MISMATCH');continue;}
      cases.push(c);
    }
    return {
      discoveryStatus:complete?'COMPLETE':'PARTIAL',
      cases,total,eligible:cases.length,exclusions,excludedByReason,
      duplicateRows,pagesRead,pageCount,pageSize,lastRangeEnd,pageCheckpoints:[...pageCheckpoints],
      filters:{status,assignee,tag,customer},discoverySource:'native-search-responses',
      ...(blocker?{blocker}:{})
    };
  };
  const ingest=async(response,start,capturedRows=null)=>{
    const rows=await readSearchPage(page,response,{start,total,pageSize,ownerFilter,status,assignee,tag},capturedRows);
    pagesRead++;
    lastRangeEnd=Math.max(lastRangeEnd,start+rows.length);
    const pageCaseIds=[];
    for(const c of rows){
      rowOccurrences++;
      if(!c.caseId){unreadableRows++;continue;}
      pageCaseIds.push(c.caseId);
      if(all.has(c.caseId)){duplicateRows++;continue;}
      all.set(c.caseId,c);
    }
    pageCheckpoints.push({pageNumber:pagesRead,start,end:start+pageSize,count:rows.length,caseIds:pageCaseIds});
    return pageCaseIds;
  };
  let prevPageCaseIds=await ingest(firstResponse,0,firstRows);
  const canResume=Boolean(
    resumeCheckpoint&&
    resumeCheckpoint.discoveryStatus==='PARTIAL'&&
    Array.isArray(resumeCheckpoint.cases)&&
    Number(resumeCheckpoint.total)===total&&
    Number(resumeCheckpoint.pageSize)===pageSize&&
    Number(resumeCheckpoint.pagesRead)>=1&&
    Number(resumeCheckpoint.pagesRead)<pageCount&&
    JSON.stringify(resumeCheckpoint.filters||{})===JSON.stringify({status,assignee,tag,customer})
  );
  if(canResume){
    for(const c of resumeCheckpoint.cases){
      if(c?.caseId&&!all.has(c.caseId))all.set(c.caseId,c);
    }
    for(const ex of resumeCheckpoint.exclusions||[]){
      if(ex?.caseId&&!all.has(ex.caseId))all.set(ex.caseId,ex);
    }
    if(Array.isArray(resumeCheckpoint.pageCheckpoints)&&resumeCheckpoint.pageCheckpoints.length>1){
      for(const cp of resumeCheckpoint.pageCheckpoints.slice(1)){
        pageCheckpoints.push(cp);
      }
      pagesRead=Math.max(pagesRead,Number(resumeCheckpoint.pagesRead)||pagesRead);
      lastRangeEnd=Math.max(lastRangeEnd,Number(resumeCheckpoint.lastRangeEnd)||0);
      duplicateRows=Math.max(duplicateRows,Number(resumeCheckpoint.duplicateRows)||0);
    }
  }
  await onPageVerified?.(buildDiscoverySnapshot({complete:false}));
  for(let pageNumber=2;pageNumber<=pageCount;pageNumber++){
    if(canResume&&pageNumber<=pagesRead&&pageCheckpoints.some(cp=>cp.pageNumber===pageNumber)){
      const nextSkip=page.locator('ul.pagination li.pagination-next:not(.disabled) a, .pagination li.pagination-next:not(.disabled) a').filter({visible:true}).first();
      if(await nextSkip.count()){
        const skipStart=(pageNumber-1)*pageSize,skipEnd=skipStart+pageSize;
        const skipPromise=captureCaseSearch(page,r=>{try{const u=new URL(r.url());return u.origin===origin&&u.pathname==='/api/case/_search'&&r.request().method()==='POST'&&u.searchParams.get('range')===`${skipStart}-${skipEnd}`}catch{return false;}});
        await nextSkip.click({force:true,timeout:15000});
        await capturedCaseSearch(skipPromise).catch(()=>{});
        prevPageCaseIds=pageCheckpoints.find(cp=>cp.pageNumber===pageNumber)?.caseIds||prevPageCaseIds;
        continue;
      }
    }
    const next=page.locator('ul.pagination li.pagination-next:not(.disabled) a, .pagination li.pagination-next:not(.disabled) a').filter({visible:true}).first();
    await next.waitFor({state:'visible',timeout:10000}).catch(()=>{});
    if(!await next.count())throw Error('CASE_LIST_NEXT_PAGE_UNAVAILABLE');
    const start=(pageNumber-1)*pageSize,end=start+pageSize,responsePromise=captureCaseSearch(page,r=>{try{const u=new URL(r.url());return u.origin===origin&&u.pathname==='/api/case/_search'&&r.request().method()==='POST'&&u.searchParams.get('range')===`${start}-${end}`}catch{return false;}});
    await next.click({force:true,timeout:15000});
    const {response,rows}=await capturedCaseSearch(responsePromise);
    const observedTotal=Number(response.headers()['x-total']);
    if(Number.isInteger(observedTotal)&&observedTotal!==total){
      throw Object.assign(Error(`CASE_PAGINATION_TOTAL_CHANGED:${total}->${observedTotal}`),{retryable:true});
    }
    const newPageCaseIds=await ingest(response,start,rows);
    const prevSet=new Set(prevPageCaseIds);
    if(newPageCaseIds.length>0&&newPageCaseIds.every(id=>prevSet.has(id))){
      throw Object.assign(Error('CASE_PAGINATION_DUPLICATE_PAGE'),{retryable:true});
    }
    let current=null,transitionVerified=false;
    for(let i=0;i<40;i++){
      current=await readList(page);
      if(!current.loading){
        const domIds=new Set((current.items||[]).map(it=>it.caseId).filter(Boolean));
        const domMatchesNew=newPageCaseIds.length>0&&newPageCaseIds.some(id=>domIds.has(id));
        const pageIndicatorMatches=current.page===String(pageNumber);
        const lastPageEndConfirmed=pageNumber===pageCount&&current.nextDisabled;
        if(pageIndicatorMatches||(newPageCaseIds.length>0&&(domMatchesNew||lastPageEndConfirmed))){
          transitionVerified=true;
          break;
        }
      }
      await pause(250);
    }
    if(!transitionVerified)throw Error('PAGINATION_PAGE_INDICATOR_NOT_VERIFIED');
    prevPageCaseIds=newPageCaseIds;
    await onPageVerified?.(buildDiscoverySnapshot({complete:false}));
  }
  if(all.size!==total&&rowOccurrences!==total)throw Object.assign(Error(`CASE_PAGINATION_INCOMPLETE:${rowOccurrences}/${total}:${all.size}`),{retryable:true});
  return buildDiscoverySnapshot({complete:true});
}

export async function loadCasePage(page,plan,origin,route='details',options={}){
  if(!origin)throw Error('THEHIVE_ORIGIN_NOT_VERIFIED');
  if(typeof page?.isClosed==='function'&&page.isClosed()){
    throw Object.assign(Error('CASE_PAGE_DETACHED'),{localTabFailure:true,outcomeClass:'LOCAL_TAB_FAILURE',phase:'open_case'});
  }
  const waitBudgetMs=Math.max(15000,Number(options.waitBudgetMs)||60000);
  const maxWaitMs=Math.max(waitBudgetMs,Number(options.maxWaitMs)||150000);
  const stallTimeoutMs=Math.max(5000,Number(options.stallTimeoutMs)||30000);
  const requireMetadata=Boolean(options.requireMetadata);
  const requireTasks=Boolean(options.requireTasks);
  const pollIntervalMs=Math.max(10,Number(options.pollIntervalMs)||500);
  const expected=`#!/case/${encodeURIComponent(plan.routeId)}/${route}`;
  const started=Date.now();
  const hardDeadline=started+maxWaitMs;

  if(pageOrigin(page)!==origin||!String(page.url()||'').includes(expected)){
    try{
      await page.goto(`${origin}/index.html${expected}`,{waitUntil:'domcontentloaded',timeout:Math.min(waitBudgetMs,60000)});
    }catch(e){
      if(page.isClosed?.()||/Target page, context or browser has been closed|Target closed|Session closed|detached/i.test(String(e?.message||''))){
        throw Object.assign(e,{localTabFailure:true,outcomeClass:'LOCAL_TAB_FAILURE',phase:'open_case'});
      }
      if(e.authRedirect||pageOrigin(page)!==origin)throw e.authRedirect?e:originMismatchError(page,origin);
      // Allow progress loop to inspect whether SPA navigation is still proceeding
    }
  }
  if(pageOrigin(page)!==origin)throw originMismatchError(page,origin);

  let lastProgressAt=Date.now();
  let lastFingerprint='';
  let lastProgressSignal='navigation_started';
  let wrongIdentitySince=null;
  let reloadedForStuckRoute=false;

  while(Date.now()<hardDeadline){
    if(typeof page?.isClosed==='function'&&page.isClosed()){
      throw Object.assign(Error('CASE_PAGE_DETACHED'),{localTabFailure:true,outcomeClass:'LOCAL_TAB_FAILURE',phase:'open_case'});
    }
    if(pageOrigin(page)!==origin)throw originMismatchError(page,origin);

    let probe;
    try{
      probe=await evalWithTimeout(page,({expectedRoute,routeName})=>{
        const visible=e=>!!e&&e.getClientRects().length>0&&getComputedStyle(e).visibility!=='hidden';
        const root=document.querySelector('[ng-app]')||document.documentElement;
        const injector=window.angular?.element(root).injector?.()||window.angular?.element(document.body).injector?.();
        let pendingRequests=0;
        try{
          const reqs=injector?injector.get('$http').pendingRequests:[];
          pendingRequests=reqs.filter(r=>!String(r?.url||'').includes('/api/stream/')).length;
        }catch{}
        const loading=[...document.querySelectorAll('[aria-busy="true"],.loading,.spinner,.cg-busy-animation,[class*="loading"]')].some(visible);
        const h3=[...document.querySelectorAll('h3')].find(e=>/Case #\s*\d+/.test(e.innerText||''));
        const caseId=h3?.innerText?.match(/Case #\s*(\d+)/)?.[1]||null;
        const terms=[...document.querySelectorAll('dt')];
        const hasAssignee=terms.some(e=>e.textContent.trim()==='Assignee'&&String(e.nextElementSibling?.innerText||'').trim().length>0);
        const hasCloseOrReopen=[...document.querySelectorAll('a[uib-tooltip="Close case"],a[uib-tooltip="Reopen case"]')].some(visible);
        const hasMetadata=Boolean(hasAssignee&&hasCloseOrReopen);
        const taskRows=document.querySelectorAll('table.tasks-table tr.task-row').length;
        const hasTasks=routeName!=='tasks'||taskRows>0||/No tasks|No records/i.test(document.body?.innerText||'');
        const errText=([...document.querySelectorAll('.toast-error,.alert-danger,[role="alert"]')].filter(visible).map(e=>e.innerText||'').join(' ')||'').trim();
        const httpMatch=errText.match(/\b(429|502|503|504)\b/);
        return {
          hash:window.location.hash||'',
          readyState:document.readyState,
          hasAngular:Boolean(injector),
          pendingRequests,
          loading,
          caseId,
          hasMetadata,
          hasTasks,
          httpErrorStatus:httpMatch?Number(httpMatch[1]):null,
          domBucket:Math.floor((document.body?.querySelectorAll('*').length||0)/25),
          matchesRoute:window.location.hash===expectedRoute
        };
      },{expectedRoute:expected,routeName:route},10000);
    }catch(e){
      if(page.isClosed?.()||/Target page, context or browser has been closed|Target closed|Session closed|Frame was detached|Execution context was destroyed/i.test(String(e?.message||''))){
        throw Object.assign(e,{localTabFailure:true,outcomeClass:'LOCAL_TAB_FAILURE',phase:'open_case'});
      }
      if(!reloadedForStuckRoute&&Date.now()-started>=25000&&(!probe?.caseId||probe.caseId!==String(plan.caseId))){
      reloadedForStuckRoute=true;
      lastProgressSignal='reloading_stuck_spa_route';
      await page.goto(`${origin}/index.html${expected}`,{waitUntil:'domcontentloaded',timeout:Math.min(waitBudgetMs,60000)}).catch(()=>{});
      await page.reload({waitUntil:'domcontentloaded',timeout:Math.min(waitBudgetMs,60000)}).catch(()=>{});
      if(pageOrigin(page)!==origin)throw originMismatchError(page,origin);
      lastProgressAt=Date.now();
      continue;
    }

    if(Date.now()-lastProgressAt>=stallTimeoutMs){
        throw Object.assign(Error(`CASE_PAGE_LOAD_STALLED:${e.message}`),{review:true,retryable:true,outcomeClass:'LOCAL_UI_TIMEOUT',phase:'open_case',lastProgressSignal});
      }
      await pause(pollIntervalMs);
      continue;
    }

    if(probe?.httpErrorStatus){
      const st=probe.httpErrorStatus;
      throw Object.assign(Error(`CASE_PAGE_HTTP_${st}`),{
        retryable:true,
        httpStatus:st,
        http429:st===429,
        http5xx:st>=500,
        outcomeClass:st===429?'BACKEND_429':'BACKEND_5XX',
        phase:'open_case'
      });
    }

    const ready=Boolean(
      probe&&
      probe.matchesRoute&&
      probe.caseId===String(plan.caseId)&&
      (!requireMetadata||probe.hasMetadata)&&
      (!requireTasks||probe.hasTasks)
    );
    if(ready){
      options.onPhaseLatency?.('open_case',Date.now()-started);
      return {elapsedMs:Date.now()-started,lastProgressSignal};
    }

    if(probe&&probe.readyState==='complete'&&!probe.loading&&probe.pendingRequests===0&&probe.caseId&&probe.caseId!==String(plan.caseId)){
      if(!wrongIdentitySince)wrongIdentitySince=Date.now();
      if(!reloadedForStuckRoute&&Date.now()-wrongIdentitySince>=3000){
        reloadedForStuckRoute=true;
        wrongIdentitySince=null;
        lastProgressSignal='reloading_stale_case_dom';
        await page.goto(`${origin}/index.html${expected}`,{waitUntil:'domcontentloaded',timeout:Math.min(waitBudgetMs,60000)}).catch(()=>{});
        await page.reload({waitUntil:'domcontentloaded',timeout:Math.min(waitBudgetMs,60000)}).catch(()=>{});
        if(pageOrigin(page)!==origin)throw originMismatchError(page,origin);
        lastProgressAt=Date.now();
        continue;
      }
      if(reloadedForStuckRoute&&Date.now()-wrongIdentitySince>=15000){
        throw Object.assign(Error('CASE_ROUTE_IDENTITY_MISMATCH'),{outcomeClass:'LOCAL_SELECTOR_ERROR',phase:'open_case',lastProgressSignal});
      }
    }else{
      wrongIdentitySince=null;
    }

    const fp=probe?`${probe.hash}|${probe.readyState}|${probe.hasAngular}|${probe.caseId}|${probe.hasMetadata}|${probe.hasTasks}|${probe.domBucket}`:'';
    if(fp&&fp!==lastFingerprint){
      lastFingerprint=fp;
      lastProgressAt=Date.now();
      lastProgressSignal=probe.caseId?`case_${probe.caseId}_dom`:probe.hasAngular?'angular_bootstrapped':`dom_${probe.readyState}`;
    }else if(probe&&(probe.pendingRequests>0||probe.loading)){
      lastProgressAt=Date.now();
      lastProgressSignal=probe.pendingRequests>0?`pending_http_${probe.pendingRequests}`:'ui_loading';
    }

    if(!reloadedForStuckRoute&&Date.now()-started>=25000&&(!probe?.caseId||probe.caseId!==String(plan.caseId))){
      reloadedForStuckRoute=true;
      lastProgressSignal='reloading_stuck_spa_route';
      await page.goto(`${origin}/index.html${expected}`,{waitUntil:'domcontentloaded',timeout:Math.min(waitBudgetMs,60000)}).catch(()=>{});
      await page.reload({waitUntil:'domcontentloaded',timeout:Math.min(waitBudgetMs,60000)}).catch(()=>{});
      if(pageOrigin(page)!==origin)throw originMismatchError(page,origin);
      lastProgressAt=Date.now();
      continue;
    }

    if(Date.now()-lastProgressAt>=stallTimeoutMs){
      const isBackendWait=Boolean(probe&&probe.pendingRequests>0);
      throw Object.assign(Error(`CASE_PAGE_LOAD_TIMEOUT:${lastProgressSignal}`),{
        review:true,
        retryable:true,
        outcomeClass:isBackendWait?'BACKEND_TIMEOUT':'LOCAL_UI_TIMEOUT',
        phase:'open_case',
        lastProgressSignal,
        elapsedMs:Date.now()-started
      });
    }
    await pause(pollIntervalMs);
  }

  throw Object.assign(Error(`CASE_PAGE_LOAD_TIMEOUT:hard_deadline:${lastProgressSignal}`),{
    review:true,
    retryable:true,
    outcomeClass:'BACKEND_TIMEOUT',
    phase:'open_case',
    lastProgressSignal,
    elapsedMs:Date.now()-started
  });
}
async function assertCaseWritable(page,plan,origin){
  await loadCasePage(page,plan,origin);
  const [identity,c]=await Promise.all([readIdentity(page),readCaseDetail(page,plan.routeId)]);
  if(c.routeId!==plan.routeId||String(c.caseId)!==String(plan.caseId)||identity.caseId!==String(plan.caseId))throw reviewError('CASE_IDENTITY_CHANGED');
  if(c.customer.toLowerCase()!==String(plan.customer).toLowerCase()||identity.customer.toLowerCase()!==String(plan.customer).toLowerCase())throw ineligibleError('CASE_CUSTOMER_IDENTITY_MISMATCH');
  if(!String(identity.assignee||'').trim()||c.owner!==plan.ownerLogin)throw ineligibleError('CASE_ASSIGNEE_IDENTITY_MISMATCH');
  if(c.title!==plan.title)throw reviewError('CASE_TITLE_CHANGED');
  if(!Array.isArray(c.tags))throw reviewError('CASE_TAGS_UNVERIFIED');
  if(plan.mode==='MODE_B_SEMANTIC_REVIEW'&&isAnomalyCase(c))throw ineligibleError('MODE_B_ANOMALY_CASE_SKIPPED');
  if(c.status!=='Open'||identity.status!=='Open')throw ineligibleError('CASE_NOT_OPEN');
  return {identity,caseRecord:c};
}
export async function reopenCase(page,plan,origin,beforeMutation=async()=>{}){
  await loadCasePage(page,plan,origin,'details',{requireMetadata:true});
  const [identity,c]=await Promise.all([readIdentity(page),readCaseDetail(page,plan.routeId)]);
  if(c.routeId!==plan.routeId||String(c.caseId)!==String(plan.caseId)||identity.caseId!==String(plan.caseId))throw reviewError('CASE_IDENTITY_CHANGED');
  if(c.customer.toLowerCase()!==String(plan.customer).toLowerCase()||identity.customer.toLowerCase()!==String(plan.customer).toLowerCase())throw ineligibleError('CASE_CUSTOMER_IDENTITY_MISMATCH');
  if(!String(identity.assignee||'').trim()||c.owner!==plan.ownerLogin)throw ineligibleError('CASE_ASSIGNEE_IDENTITY_MISMATCH');
  if(c.title!==plan.title)throw reviewError('CASE_TITLE_CHANGED');
  if(plan.mode==='MODE_B_SEMANTIC_REVIEW'&&isAnomalyCase(c))throw ineligibleError('MODE_B_ANOMALY_CASE_SKIPPED');
  if(c.status==='Open'&&identity.status==='Open')return {state:'ALREADY_OPEN',caseId:plan.caseId,changed:false,observedAt:now()};
  const reopen=page.locator('a[uib-tooltip="Reopen case"]').filter({visible:true});
  if(await reopen.count()!==1)throw reviewError('NATIVE_REOPEN_ACTION_NOT_UNIQUE');
  await beforeMutation();
  await reopen.scrollIntoViewIfNeeded().catch(()=>{});
  await reopen.click({timeout:15000}).catch(async()=>{
    await page.evaluate(()=>{const a=[...document.querySelectorAll('a[uib-tooltip="Reopen case"]')].find(e=>e.getClientRects().length>0);a?.click();});
  });
  const confirmBtn=page.locator('.modal-dialog button.btn-primary, .modal-dialog button.btn-warning, .modal-dialog button:has-text("Yes"), .modal-dialog button:has-text("Confirm"), .modal-dialog button:has-text("Reopen")').filter({visible:true}).first();
  if(await confirmBtn.waitFor({state:'visible',timeout:2500}).then(()=>true).catch(()=>false)){
    await confirmBtn.scrollIntoViewIfNeeded().catch(()=>{});
    await confirmBtn.click({force:true,timeout:10000}).catch(async()=>{
      await confirmBtn.evaluate(el=>el.click()).catch(()=>{});
    });
  }
  const deadline=Date.now()+30000;
  while(Date.now()<deadline){
    await pause(800);
    const [idAfter,cAfter]=await Promise.all([readIdentity(page).catch(()=>null),readOneCase(page,plan.routeId).catch(()=>null)]);
    if(idAfter?.status==='Open'&&cAfter?.status==='Open')return {state:'REOPENED',caseId:plan.caseId,changed:true,observedAt:now()};
  }
  throw Object.assign(Error('REOPEN_CASE_READBACK_TIMEOUT'),{review:true,retryable:true});
}
async function readOneCaseObservables(page,routeId){
  try{return await readAllTheHiveSearch(page,'/api/case/artifact/_search',{query:{_parent:{_type:'case',_query:{_id:routeId}}}},'observables');}catch{return [];}
}
export async function readCaseSnapshot(page,{origin,caseId,routeId,tabKey,waitBudgetMs=60000,onPhaseLatency=null}){
  const plan={caseId:String(caseId),routeId:String(routeId)};await loadCasePage(page,plan,origin,'details',{waitBudgetMs,requireMetadata:true,onPhaseLatency});
  let lastError;
  for(let attempt=0;attempt<3;attempt++){
    try{
      const [identity,c,tasks,observables]=await Promise.all([readIdentity(page),readCaseDetail(page,plan.routeId),readOneCaseTasks(page,plan.routeId),readOneCaseObservables(page,plan.routeId)]);
      if(c.routeId!==plan.routeId||c.caseId!==plan.caseId||identity.caseId!==plan.caseId)throw reviewError('CASE_IDENTITY_MISMATCH');
      if(c.customer.toLowerCase()!==identity.customer.toLowerCase())throw reviewError('CASE_CUSTOMER_READS_DISAGREE');
      return {case:{...c,assignee:identity.assignee,uiStatus:identity.status},tasks,observables,source:{platform:'THEHIVE',url:page.url(),tabKey,observedAt:now()},evidenceRef:null};
    }catch(e){lastError=e;if(!e.retryable&&attempt===2)throw e;if(attempt<2)await pause([700,1800][attempt]);}
  }
  throw Object.assign(Error(`CASE_SNAPSHOT_READ_FAILED:${lastError?.message||'unknown'}`),{retryable:true});
}
function descriptionHunks(baseText,changedText){
  const base=baseText.split('\n'),changed=changedText.split('\n'),width=changed.length+1,cells=(base.length+1)*width;
  if(cells>10_000_000)throw reviewError('DESCRIPTION_DIFF_TOO_COMPLEX');
  const lcs=new Uint32Array(cells);
  for(let i=base.length-1;i>=0;i--)for(let j=changed.length-1;j>=0;j--)lcs[i*width+j]=base[i]===changed[j]?1+lcs[(i+1)*width+j+1]:Math.max(lcs[(i+1)*width+j],lcs[i*width+j+1]);
  const edits=[];let i=0,j=0,hunk=null;
  const flush=()=>{if(hunk){edits.push(hunk);hunk=null;}};
  while(i<base.length||j<changed.length){
    if(i<base.length&&j<changed.length&&base[i]===changed[j]){flush();i++;j++;continue;}
    if(!hunk)hunk={start:i,deleteCount:0,insert:[]};
    if(i<base.length&&(j>=changed.length||lcs[(i+1)*width+j]>=lcs[i*width+j+1])){hunk.deleteCount++;i++;}
    else {hunk.insert.push(changed[j++]);}
  }
  flush();return edits;
}
export function mergeApprovedDescription(base,approved,current){
  if(typeof base!=='string'||typeof approved!=='string'||typeof current!=='string')throw reviewError('DESCRIPTION_PLAN_INVALID');
  if(current===base)return approved;
  if(approved===base)return current;
  if(current.startsWith(base))return approved+current.slice(base.length);
  if(current.endsWith(base))return current.slice(0,-base.length)+approved;
  const approvedEdits=descriptionHunks(base,approved),currentEdits=descriptionHunks(base,current),combined=[...currentEdits];
  for(const proposed of approvedEdits){
    const same=currentEdits.find(edit=>edit.start===proposed.start&&edit.deleteCount===proposed.deleteCount&&edit.insert.length===proposed.insert.length&&edit.insert.every((line,index)=>line===proposed.insert[index]));
    if(same)continue;
    const end=proposed.start+proposed.deleteCount;
    const conflict=currentEdits.some(existing=>{
      const existingEnd=existing.start+existing.deleteCount;
      if(!proposed.deleteCount&&!existing.deleteCount)return proposed.start===existing.start;
      if(!proposed.deleteCount)return proposed.start>=existing.start&&proposed.start<=existingEnd;
      if(!existing.deleteCount)return existing.start>=proposed.start&&existing.start<=end;
      return proposed.start<existingEnd&&existing.start<end;
    });
    if(conflict)throw reviewError('DESCRIPTION_CHANGES_OVERLAP_AFTER_APPROVAL');
    combined.push(proposed);
  }
  combined.sort((a,b)=>a.start-b.start||a.deleteCount-b.deleteCount);
  const lines=base.split('\n'),out=[];let cursor=0;
  for(const edit of combined){if(edit.start<cursor)throw reviewError('DESCRIPTION_CHANGES_OVERLAP_AFTER_APPROVAL');out.push(...lines.slice(cursor,edit.start),...edit.insert);cursor=edit.start+edit.deleteCount;}
  out.push(...lines.slice(cursor));return out.join('\n');
}
import {verifyFillSource} from './investigation-gate.mjs';
export async function fillDescription(page,plan,origin,beforeMutation=async()=>{}){
  if(typeof plan.descriptionDraft!=='string'||typeof plan.descriptionBefore!=='string'||plan.descriptionDraft.length>200000)throw reviewError('DESCRIPTION_PLAN_INVALID');
  const {caseRecord}=await assertCaseWritable(page,plan,origin);
  verifyFillSource(caseRecord,plan);
  const mergedDescription=mergeApprovedDescription(plan.descriptionBefore,plan.descriptionDraft,caseRecord.description);
  if(caseRecord.description===mergedDescription)return {state:'DESCRIPTION_VERIFIED',caseId:plan.caseId,descriptionChanged:false,observedAt:now()};
  const editor=page.locator('div.description-pane updatable-text[on-update*="description"]');
  if(await editor.count()!==1)throw reviewError('DESCRIPTION_EDITOR_NOT_UNIQUE');
  const edit=editor.locator('a[ng-click="edit()"]');if(await edit.count()!==1)throw reviewError('DESCRIPTION_EDIT_CONTROL_NOT_UNIQUE');
  await editor.hover({force:true}).catch(()=>{});
  await edit.click({timeout:5000}).catch(async()=>{
    await page.evaluate(()=>{
      const ed=document.querySelector('div.description-pane updatable-text[on-update*="description"]');
      ed?.querySelector('a[ng-click="edit()"]')?.click();
    });
  });
  const input=editor.locator('textarea[name="content"]');
  await input.waitFor({state:'visible',timeout:5000}).catch(async()=>{
    await page.evaluate(()=>{
      const ed=document.querySelector('div.description-pane updatable-text[on-update*="description"]');
      const scope=window.angular?.element(ed)?.isolateScope?.()||window.angular?.element(ed)?.scope?.();
      if(scope&&typeof scope.edit==='function')scope.$apply(()=>scope.edit());
    });
    await input.waitFor({state:'visible',timeout:8000});
  });
  const editorValue=await input.inputValue();
  if(editorValue!==caseRecord.description){await editor.locator('span[ng-click="cancel()"]' ).first().click().catch(()=>{});throw reviewError('DESCRIPTION_EDITOR_READBACK_CHANGED');}
  await input.fill(mergedDescription);if(await input.inputValue()!==mergedDescription)throw Error('DESCRIPTION_DRAFT_NOT_VERIFIED_IN_EDITOR');
  await input.dispatchEvent('change').catch(()=>{});
  const save=editor.locator('span[ng-click="update()"]');if(await save.count()!==1)throw reviewError('DESCRIPTION_SAVE_CONTROL_NOT_UNIQUE');
  await beforeMutation();
  await save.click({timeout:15000}).catch(async()=>{
    await save.dispatchEvent('click').catch(()=>{});
  });
  await input.waitFor({state:'hidden',timeout:3000}).catch(async()=>{
    await page.evaluate(()=>{
      const ed=document.querySelector('div.description-pane updatable-text[on-update*="description"]');
      const btn=ed?.querySelector('span[ng-click="update()"]');
      if(btn)btn.click();
      const scope=window.angular?.element(ed)?.isolateScope?.()||window.angular?.element(ed)?.scope?.();
      if(scope&&typeof scope.update==='function')scope.$apply(()=>scope.update());
    }).catch(()=>{});
  });
  let last=null;const hardDeadline=Date.now()+120000;let stallDeadline=Date.now()+60000;
  while(Date.now()<hardDeadline&&Date.now()<stallDeadline){
    const pendingHttp=await page.evaluate(()=>{try{const root=document.querySelector('[ng-app]')||document.body;return window.angular?.element(root)?.injector?.()?.get('$http')?.pendingRequests?.length||0;}catch{return 0;}}).catch(()=>0);
    if(pendingHttp>0)stallDeadline=Math.max(stallDeadline,Date.now()+20000);
    try{last=await readCaseDetail(page,plan.routeId);if(last.description===mergedDescription)return {state:'DESCRIPTION_VERIFIED',caseId:plan.caseId,descriptionChanged:true,mergedConcurrentChanges:caseRecord.description!==plan.descriptionBefore,observedAt:now()};if(last.description!==caseRecord.description)throw Object.assign(reviewError('DESCRIPTION_READBACK_MISMATCH'),{uncertain:true});}catch(e){if(e.uncertain)throw e;last={error:e.message};}
    await pause(1500);
  }
  throw Object.assign(Error(`DESCRIPTION_SAVE_READBACK_UNRESOLVED:${last?.error||'unchanged'}`),{uncertain:true});
}
async function readTaskAfterMutation(page,routeId,taskId,expectedStatuses){
  const deadline=Date.now()+60000;let last=null,attempt=0;
  while(Date.now()<deadline){
    try{const tasks=await readOneCaseTasks(page,routeId);last=tasks.find(t=>String(t.id)===String(taskId));if(!last)throw Object.assign(Error('TASK_ID_MISSING_AFTER_MUTATION'),{uncertain:true});if(expectedStatuses.includes(last.status))return last;}catch(e){if(e.uncertain)throw e;last={error:e.message};}
    attempt++;await pause(Math.min(5000,700*2**Math.min(attempt,3)));
  }
  throw Object.assign(Error(`TASK_MUTATION_READBACK_UNRESOLVED:${last?.status||last?.error||'unknown'}`),{uncertain:true});
}
export async function completeRequiredTasks(page,plan,origin,beforeMutation=async()=>{}){
  await assertCaseWritable(page,plan,origin);
  const tasks=await readOneCaseTasks(page,plan.routeId),current=new Map(tasks.map(t=>[String(t.id),t]));
  const snapshot=Array.isArray(plan.taskSnapshot)?plan.taskSnapshot:[];
  if(snapshot.length!==tasks.length||snapshot.some(t=>{const a=current.get(String(t.id));return !a||a.title!==t.title||a.group!==t.group||!(a.status===t.status||(['Waiting','InProgress'].includes(t.status)&&a.status==='Completed'));}))throw reviewError('TASK_SCOPE_CHANGED_AFTER_APPROVAL');
  const completed=[];
  for(const required of plan.requiredTasks||[]){
    const task=current.get(String(required.id));if(!task||task.title!==required.title||task.group!==required.group)throw reviewError('MANDATORY_TASK_IDENTITY_CHANGED');
    if(task.status==='Completed'){completed.push({id:task.id,status:'SKIPPED_ALREADY_COMPLETED'});continue;}
    if(!['Waiting','InProgress'].includes(task.status)||!['Waiting','InProgress'].includes(required.status)||required.effect!=='COMPLETE_BEFORE_CLOSE')throw reviewError('MANDATORY_TASK_OPERATION_NOT_APPROVED');
    await loadCasePage(page,plan,origin,'tasks');
    const rows=page.locator('table.tasks-table tr.task-row').filter({hasText:required.title});
    const matches=[];for(let i=0;i<await rows.count();i++){const row=rows.nth(i),cells=row.locator('td');if((await cells.nth(2).innerText().catch(()=>'' )).trim()===required.group&&(await cells.nth(3).innerText().catch(()=>'' )).trim()===required.title)matches.push(row);}
    if(matches.length!==1)throw reviewError('MANDATORY_TASK_UI_ROW_NOT_UNIQUE');
    let liveStatus=task.status;
    if(liveStatus==='Waiting'){
      const start=matches[0].locator('.task-actions [ng-click="startTask(task)"]');if(await start.count()!==1||!await start.isVisible())throw reviewError('TASK_START_CONTROL_NOT_UNIQUE');
      await beforeMutation();
      try{await start.click({timeout:15000});}catch{}
      const afterStart=await readTaskAfterMutation(page,plan.routeId,required.id,['InProgress','Completed']);liveStatus=afterStart.status;
    }
    if(liveStatus==='InProgress'){
      await loadCasePage(page,plan,origin,'tasks');
      const rowsNow=page.locator('table.tasks-table tr.task-row').filter({hasText:required.title}),rowMatches=[];
      for(let i=0;i<await rowsNow.count();i++){const row=rowsNow.nth(i),cells=row.locator('td');if((await cells.nth(2).innerText().catch(()=>'' )).trim()===required.group&&(await cells.nth(3).innerText().catch(()=>'' )).trim()===required.title)rowMatches.push(row);}
      if(rowMatches.length!==1)throw reviewError('MANDATORY_TASK_UI_ROW_NOT_UNIQUE');
      const close=rowMatches[0].locator('.task-actions [ng-click="closeTask(task)"]');if(await close.count()!==1||!await close.isVisible())throw reviewError('TASK_COMPLETE_CONTROL_NOT_UNIQUE');
      await beforeMutation();
      try{await close.click({timeout:15000});}catch{}
      await readTaskAfterMutation(page,plan.routeId,required.id,['Completed']);liveStatus='Completed';
    }
    completed.push({id:required.id,status:'COMPLETED_VERIFIED'});current.set(String(required.id),{...task,status:liveStatus});
  }
  return {caseId:plan.caseId,completedTasks:completed,observedAt:now()};
}

export async function closeOnly(page,plan,origin,beforeMutation=async()=>{},options={}){
  if(!/^[A-Za-z0-9_-]{8,80}$/.test(String(plan.routeId||'')))throw Error('CASE_NATIVE_ROUTE_ID_UNVERIFIED');
  if(!Number.isInteger(plan.revision)||plan.revision<1||!Array.isArray(plan.taskSnapshot)||!Array.isArray(plan.nativeCloseTasks)||!Array.isArray(plan.requiredTasks))throw reviewError('VERIFIED_TASK_PLAN_REQUIRED');
  const waitBudgetMs=Math.max(30000,Number(options.waitBudgetMs)||60000);
  await loadCasePage(page,plan,origin,'details',{...options,waitBudgetMs,requireMetadata:true});
  const route=new URL(page.url());if(route.origin!==origin||route.hash!==`#!/case/${plan.routeId}/details`)throw Error('CASE_ROUTE_IDENTITY_MISMATCH');
  let identity,caseRecord;for(let i=0;i<4;i++){
    try{[identity,caseRecord]=await Promise.all([readIdentity(page),readOneCase(page,plan.routeId)]);if(identity.caseId===String(plan.caseId)&&identity.customer&&identity.assignee&&identity.status!=='UNKNOWN'&&caseRecord)break;}catch(e){if(i===3)throw Object.assign(e,{review:true,retryable:true});}
    if(i<3)await pause([500,1000,1800][i]);
  }
  if(!caseRecord||String(caseRecord.caseId)!==String(plan.caseId)||identity.caseId!==String(plan.caseId))throw reviewError('CASE_DETAIL_IDENTITY_NOT_VERIFIED');
  if(!identity.customer||caseRecord.customer.toLowerCase()!==String(plan.customer).toLowerCase()||identity.customer.toLowerCase()!==String(plan.customer).toLowerCase())throw ineligibleError('CASE_CUSTOMER_IDENTITY_MISMATCH');
  if(!String(identity.assignee||'').trim()||caseRecord.owner!==plan.ownerLogin)throw ineligibleError('CASE_ASSIGNEE_IDENTITY_MISMATCH');
  if(!Array.isArray(caseRecord.tags))throw reviewError('CASE_TAGS_UNVERIFIED');
  if(plan.mode==='INVESTIGATED_FILL_CLOSE' && (caseRecord.description !== plan.descriptionDraft ||
     caseRecord.tags.some(t=>String(t).trim().toLowerCase()==='noibo')))throw reviewError('CASE_CHANGED_AFTER_FILL');
  if(plan.mode==='MODE_B_SEMANTIC_REVIEW'&&(caseRecord.tags.some(t=>String(t).toLowerCase()==='anomaly')||/\banomaly\b/i.test(caseRecord.title)))throw ineligibleError('MODE_B_ANOMALY_CASE_SKIPPED');
  if(caseRecord.status!=='Open'||identity.status!=='Open')throw ineligibleError('CASE_NOT_OPEN');
  if(caseRecord.title!==plan.title)throw ineligibleError('CASE_TITLE_IDENTITY_MISMATCH');
  let currentTasks;try{currentTasks=await readOneCaseTasks(page,plan.routeId);}catch(e){throw Object.assign(e,{review:true,retryable:true});}
  const currentOpen=currentTasks.filter(t=>OPEN_TASK_STATUSES.has(t.status));
  const approvedOpen=new Map(plan.nativeCloseTasks.map(t=>[String(t.id),t]));
  const reopenedCancelIds=new Set((plan.reopenBeforeFill?plan.taskSnapshot:[]).filter(t=>t.status==='Cancel').map(t=>String(t.id)));
  if(currentOpen.some(t=>!reopenedCancelIds.has(String(t.id))&&(!approvedOpen.has(String(t.id))||taskKey(t)!==taskKey(approvedOpen.get(String(t.id))))))throw reviewError('TASK_SCOPE_CHANGED_AFTER_PLAN_APPROVAL');
  const currentById=new Map(currentTasks.map(t=>[String(t.id),t]));
  for(const expected of plan.nativeCloseTasks){const actual=currentById.get(String(expected.id));if(!actual||taskKey(actual)!==taskKey(expected))throw reviewError('NATIVE_CLOSE_TASK_CHANGED_AFTER_PLAN_APPROVAL');}
  const approvedRequired=new Map(plan.requiredTasks.map(t=>[String(t.id),t]));
  for(const expected of plan.taskSnapshot){const actual=currentById.get(String(expected.id));if(!actual||actual.title!==expected.title||actual.group!==expected.group)throw reviewError('TASK_IDENTITY_CHANGED_AFTER_PLAN_APPROVAL');const required=approvedRequired.get(String(expected.id));const completedAsApproved=required?.effect==='COMPLETE_BEFORE_CLOSE'&&['Waiting','InProgress'].includes(expected.status)&&actual.status==='Completed';const reopenedFromCancel=Boolean(plan.reopenBeforeFill)&&expected.status==='Cancel'&&OPEN_TASK_STATUSES.has(actual.status);if(!completedAsApproved&&!reopenedFromCancel&&actual.status!==expected.status)throw reviewError('TASK_STATUS_CHANGED_AFTER_PLAN_APPROVAL');}
  const requiredByTitle=new Map(currentTasks.map(t=>[t.title.toLowerCase(),t]));
  for(const required of plan.requiredTasks){const t=requiredByTitle.get(required.title.toLowerCase());if(!t||String(t.id)!==String(required.id))throw reviewError('MANDATORY_TASK_IDENTITY_CHANGED');}
  for(const required of plan.requiredTasks){const t=requiredByTitle.get(required.title.toLowerCase());if(t.status!==required.status&&!((required.status==='Waiting'||required.status==='InProgress')&&t.status==='Completed'))throw reviewError('MANDATORY_TASK_STATUS_CHANGED');}
  if(!['SET_SEVERITY_ONLY','UPDATE_FIELDS'].includes(plan.action)&&[3,4].includes(Number(caseRecord.severity)))await beforeMutation();
  const severityResult=await setSeverityMediumBeforeClose(page,plan,caseRecord);
  const close=page.locator('a[uib-tooltip="Close case"]').filter({visible:true});if(await close.count()!==1)throw reviewError('NATIVE_CLOSE_ACTION_NOT_UNIQUE');
  try{await close.click({timeout:Math.min(Math.max(waitBudgetMs,45000),90000)});}catch(e){
    if(await close.count()===1&&await close.isVisible().catch(()=>false))await close.click({force:true,timeout:15000});
    else throw Object.assign(e,{outcomeClass:'LOCAL_SELECTOR_ERROR',phase:'close'});
  }
  const actionTimeout=Math.min(Math.max(waitBudgetMs,60000),90000);
  const targetHeading=`Close Case #${plan.caseId}`;
  const closeDialog=page.getByRole('dialog').filter({visible:true,hasText:targetHeading}).last();
  let dialog=closeDialog;
  const appeared=await closeDialog.waitFor({state:'visible',timeout:10000}).then(()=>true).catch(()=>false);
  if(!appeared){
    await page.evaluate(()=>{const a=[...document.querySelectorAll('a[uib-tooltip="Close case"]')].find(e=>e.getClientRects().length>0);a?.click();});
    const reappeared=await closeDialog.waitFor({state:'visible',timeout:actionTimeout}).then(()=>true).catch(()=>false);
    if(!reappeared){
      dialog=page.getByRole('dialog').filter({visible:true}).last();
      await dialog.waitFor({state:'visible',timeout:10000});
    }
  }
  let heading='';
  for(let hTry=0;hTry<10;hTry++){
    heading=(await dialog.locator('h3').first().innerText().catch(()=>'')).trim();
    if(heading===targetHeading)break;
    await pause(500);
  }
  if(heading!==targetHeading)throw Error('CLOSE_DIALOG_CASE_MISMATCH');
  const closeTasks=dialog.getByRole('button',{name:'Close tasks and case',exact:true});
  if(currentOpen.length){
    await page.waitForFunction(count=>{const d=[...document.querySelectorAll('[role="dialog"]')].find(x=>x.getClientRects().length);return Boolean(d&&[...d.querySelectorAll('tbody tr')].filter(r=>r.getClientRects().length).length>=count);},currentOpen.length,{timeout:actionTimeout}).catch(()=>{});
    const rows=await dialog.evaluate(d=>[...d.querySelectorAll('tbody tr')].filter(r=>r.getClientRects().length).map(r=>String(r.cells[1]?.innerText||'').trim()).filter(Boolean)).catch(()=>[]);
    const expectedTitles=currentOpen.map(t=>t.title).sort(),listedTitles=[...rows].sort();
    if(!(await closeTasks.count())||JSON.stringify(expectedTitles)!==JSON.stringify(listedTitles)){await dialog.getByRole('button',{name:'Cancel',exact:true}).click().catch(()=>{});throw reviewError('NATIVE_CLOSE_TASK_LIST_MISMATCH');}
    try{
      await closeTasks.click({timeout:Math.min(actionTimeout,30000)});
    }catch{
      if(await closeTasks.isVisible().catch(()=>false)&&await closeTasks.isEnabled().catch(()=>false)){
        await closeTasks.click({force:true,timeout:15000});
      }else{
        await closeTasks.click({timeout:actionTimeout});
      }
    }
    await dialog.getByPlaceholder('Close summary',{exact:true}).waitFor({state:'visible',timeout:actionTimeout});
  }else if(await closeTasks.count()){
    const rows=await dialog.locator('tbody tr:visible').count().catch(()=>0);
    if(rows){await dialog.getByRole('button',{name:'Cancel',exact:true}).click().catch(()=>{});throw reviewError('UNPLANNED_NATIVE_TASKS_PRESENT');}
  }
  const resolutionValue=normalizeResolutionStatus(plan.classification||'Indeterminate');const allowedResolutions=plan.mode==='INVESTIGATED_FILL_CLOSE' ? ['True Positive','False Positive','Indeterminate'] : ['SET_SEVERITY_ONLY','UPDATE_FIELDS'].includes(plan.action)?['True Positive','False Positive','Indeterminate','Other','Duplicated']:['False Positive','Indeterminate'];if(!allowedResolutions.includes(resolutionValue))throw reviewError('CLOSE_CLASSIFICATION_NOT_ELIGIBLE');
  const resolutionAll=dialog.locator(`label[uib-btn-radio="'${resolutionValue}'"]`);
  await resolutionAll.filter({visible:true}).first().waitFor({state:'visible',timeout:Math.min(actionTimeout,10000)}).catch(()=>{});
  const resolutionVis=resolutionAll.filter({visible:true});
  const visCount=await resolutionVis.count();
  const resolution=visCount>=1?resolutionVis.first():resolutionAll.first();
  if(visCount<1&&(await resolutionAll.count())<1)throw Error('CLOSE_RESOLUTION_OPTION_NOT_UNIQUE');
  await resolution.scrollIntoViewIfNeeded().catch(()=>{});
  try{
    await resolution.click({timeout:Math.min(actionTimeout,20000)});
  }catch{
    const alreadyActive=await resolution.evaluate(el=>el.classList.contains('active')).catch(()=>false);
    if(!alreadyActive){
      await resolution.click({force:true,timeout:10000}).catch(async()=>{
        await resolution.evaluate(el=>el.click());
      });
    }
  }
  const summary=dialog.getByPlaceholder('Close summary',{exact:true});if(await summary.count()!==1)throw Error('CLOSE_SUMMARY_FIELD_NOT_UNIQUE');
  await summary.fill(plan.closeSummary);
  if((await summary.inputValue())!==plan.closeSummary)throw Error('CLOSE_SUMMARY_NOT_VERIFIED');
  const submit=dialog.getByRole('button',{name:'Close case',exact:true});if(await submit.count()!==1||await submit.isDisabled())throw reviewError('CLOSE_FORM_NOT_READY');
  await beforeMutation();
  let clickFailed=false;
  try{
    await submit.click({timeout:Math.min(actionTimeout,30000)});
  }catch{
    clickFailed=true;
  }
  const readback=await verifyClosedReadback(page,plan,origin);
  if(!readback.verified){
    const observedStatus=readback.last?.c?.status;
    const status=['Open','Resolved','Closed'].includes(observedStatus)?observedStatus:'unavailable';
    const dialogVisible=await dialog.isVisible().catch(()=>false);
    throw Object.assign(Error(`CLOSE_SUBMITTED_READBACK_UNRESOLVED (clickFailed=${clickFailed}, observedStatus=${status}, dialogVisible=${dialogVisible})`),{uncertain:true});
  }
  if(readback.severity!==severityResult.severityAfterAdjustment)throw Object.assign(Error('CLOSE_READBACK_SEVERITY_MISMATCH'),{uncertain:true});
  return {...readback,...severityResult};
}

export async function readCaseAlertInventory(page, { origin, caseId, routeId, tabKey, sameNameSampleSize = 1, allowPartial = false }) {
  if (!origin) throw Error('THEHIVE_ORIGIN_NOT_VERIFIED');
  const plan = { caseId: String(caseId), routeId: String(routeId) };
  await loadCasePage(page, plan, origin, 'alerts');
  try {
    await page.waitForFunction(() => [...document.querySelectorAll('table')].some(t => {
      const headers = [...t.querySelectorAll('thead th')].map(e => (e.innerText || '').trim());
      return headers.includes('Reference') && headers.includes('Type') && headers.includes('Source') && headers.includes('Severity') &&
        (t.querySelectorAll('tbody tr').length > 0 || /No records/i.test(document.body?.innerText || ''));
    }), null, { timeout: 60000 });
  } catch (e) {
    if (pageOrigin(page) !== origin) throw originMismatchError(page, origin);
    throw e;
  }

  const readAlertsPageState = () => page.evaluate(hiveAlertPage);

  let state = null;
  for (let i = 0; i < 40; i++) {
    state = await readAlertsPageState();
    if (state.ready && !state.loading && Number.isInteger(state.declaredTotal)) break;
    await pause(250);
  }
  if (!state?.ready || !Number.isInteger(state.declaredTotal)) {
    throw Object.assign(Error('ALERT_INVENTORY_TOTAL_UNVERIFIED'), { retryable: true });
  }

  const total = state.declaredTotal;
  const collected = new Map();
  let pagesRead = 0;
  const ingestRows = rows => {
    pagesRead++;
    for (const r of rows) {
      if (!r.alertId) continue;
      if (!collected.has(r.alertId)) collected.set(r.alertId, { ...r, page: pagesRead });
    }
  };

  if (total > 0) {
    ingestRows(state.rows);
    while (collected.size < total && !state.nextDisabled) {
      const prevPage = state.activePage;
      const prevIds = new Set((state.rows || []).map(r => r.alertId));
      const next = page.locator('ul.pagination li.pagination-next:not(.disabled) a, .pagination li.pagination-next:not(.disabled) a').filter({ visible: true }).first();
      if (!(await next.count())) break;
      await next.click({ timeout: 15000 });
      let nextState = null;
      for (let i = 0; i < 60; i++) {
        nextState = await readAlertsPageState();
        const rowsChanged = (nextState.rows || []).some(r => !prevIds.has(r.alertId));
        if (nextState.ready && !nextState.loading && (nextState.activePage !== prevPage || rowsChanged)) break;
        await pause(250);
      }
      const rowsChanged = (nextState?.rows || []).some(r => !prevIds.has(r.alertId));
      if (!nextState?.ready || (nextState.activePage === prevPage && !rowsChanged)) {
        if (allowPartial) break;
        throw Object.assign(Error('ALERT_INVENTORY_PAGINATION_STALLED'), { retryable: true });
      }
      state = nextState;
      ingestRows(state.rows);
    }
    if (!allowPartial && collected.size !== total) {
      throw Object.assign(Error(`ALERT_INVENTORY_INCOMPLETE:${collected.size}/${total}`), { retryable: true });
    }
  } else {
    pagesRead = 1;
  }

  const alerts = [...collected.values()];
  const sampling = alerts.length !== total ? null : selectAlertSamples(alerts, {
    inventoryComplete: true,
    liveReadVerified: true,
    sameNameSampleSize
  });
  return {
    caseId: String(caseId),
    routeId: String(routeId),
    totalAlerts: total,
    pagesRead,
    inventoryComplete: alerts.length === total,
    alerts,
    sampling,
    source: { platform: 'THEHIVE', url: page.url(), tabKey, observedAt: now() }
  };
}

export async function normalizeTagsToNoibo(page, plan, origin, beforeMutation = async () => {}) {
  const explicitNeeded = Boolean(plan?.tagsNormalization?.needed);
  if (!explicitNeeded && plan?.action !== 'CLOSE_ONLY') {
    return { state: 'TAGS_UNCHANGED', caseId: plan?.caseId, changed: false, observedAt: now() };
  }
  const targetTags = Array.isArray(plan?.tagsNormalization?.targetTags) ? plan.tagsNormalization.targetTags : ['noibo'];
  const { caseRecord } = await assertCaseWritable(page, plan, origin);
  const currentNorm = (caseRecord.tags || []).map(t => String(t).trim().toLowerCase()).sort();
  const targetNorm = targetTags.map(t => String(t).trim().toLowerCase()).sort();
  if (JSON.stringify(currentNorm) === JSON.stringify(targetNorm)) {
    return { state: 'TAGS_VERIFIED', caseId: plan.caseId, changed: false, tags: caseRecord.tags, observedAt: now() };
  }
  if (!explicitNeeded) {
    await loadCasePage(page, plan, origin, 'alerts', { waitBudgetMs: 45000 });
    await page.waitForFunction(() => {
      const bodyText = document.body?.innerText || '';
      return /\bAll\s*\(\s*\d+\s*\)/i.test(bodyText) || /\bNo records\b/i.test(bodyText);
    }, null, { timeout: 30000 }).catch(() => {});
    const alertCount = await page.evaluate(() => {
      const bodyText = document.body?.innerText || '';
      const m = bodyText.match(/\bAll\s*\(\s*(\d+)\s*\)/i);
      if (m) return Number(m[1]);
      if (/\bNo records\b/i.test(bodyText)) return 0;
      return null;
    });
    if (alertCount !== 0) {
      return { state: 'TAGS_UNCHANGED', caseId: plan.caseId, changed: false, alertCount, observedAt: now() };
    }
    await loadCasePage(page, plan, origin, 'details', { waitBudgetMs: 45000, requireMetadata: true });
  }

  const updatableTags = page.locator('updatable-tags');
  if (await updatableTags.count() === 1) {
    await updatableTags.locator('span[ng-mouseenter]').first().hover({ force: true }).catch(() => {});
    await page.evaluate(() => {
      const el = document.querySelector('updatable-tags i[ng-click="edit()"], updatable-tags a[uib-tooltip="edit"]');
      el?.click();
    });
    await updatableTags.locator('tags-input input.input, tags-input .tags input').first().waitFor({ state: 'visible', timeout: 10000 }).catch(async () => {
      await page.evaluate(() => {
        const host = document.querySelector('updatable-tags span[ng-click*="edit"], updatable-tags i[ng-click="edit()"]');
        host?.click();
        const scope = window.angular?.element(document.querySelector('updatable-tags'))?.isolateScope?.() || window.angular?.element(document.querySelector('updatable-tags'))?.scope?.();
        if (scope && typeof scope.edit === 'function') { scope.$apply(() => scope.edit()); }
      });
    });
    await updatableTags.locator('tags-input input.input, tags-input .tags input').first().waitFor({ state: 'visible', timeout: 8000 }).catch(() => {});
  }
  const tagsHost = page.locator('updatable-tags tags-input, tags-input[ng-model*="tags"], .case-tags tags-input').first();
  if (await tagsHost.count() !== 1) throw reviewError('CASE_TAGS_EDITOR_NOT_UNIQUE');

  await beforeMutation();
  const input = tagsHost.locator('input.input, .tags input').first();
  if (!(await input.isVisible().catch(() => false))) {
    throw reviewError('CASE_TAGS_EDITOR_NOT_VISIBLE');
  }
  const removeButtons = tagsHost.locator('.tag-item a.remove-button');
  for (let i = await removeButtons.count() - 1; i >= 0; i--) {
    await removeButtons.nth(i).click({ timeout: 5000, force: true }).catch(() => {});
  }
  for (const tag of targetTags) {
    await input.click({ timeout: 5000, force: true });
    await input.fill(tag);
    await input.press('Enter');
  }
  if (await updatableTags.count() === 1) {
    const saveTagsBtn = updatableTags.locator('span[ng-click="update()"]').first();
    if (await saveTagsBtn.count() === 1) {
      await saveTagsBtn.click({ timeout: 10000, force: true }).catch(() => {});
    }
  }

  const deadline = Date.now() + 30000;
  while (Date.now() < deadline) {
    const updated = await readCaseDetail(page, plan.routeId).catch(() => null);
    if (updated) {
      const updatedNorm = (updated.tags || []).map(t => String(t).trim().toLowerCase()).sort();
      if (JSON.stringify(updatedNorm) === JSON.stringify(targetNorm)) {
        return { state: 'TAGS_VERIFIED', caseId: plan.caseId, changed: true, tags: updated.tags, observedAt: now() };
      }
    }
    await pause(800);
  }
  throw Object.assign(Error('CASE_TAGS_NORMALIZATION_READBACK_UNRESOLVED'), { uncertain: true });
}

export async function updateCaseTags(page, plan, origin, beforeMutation = async () => {}) {
  const tagsPolicy = plan.tagsPolicy;
  if (!tagsPolicy || (!tagsPolicy.add?.length && !tagsPolicy.remove?.length)) {
    return { state: 'TAGS_UNCHANGED', caseId: plan.caseId, changed: false, observedAt: now() };
  }
  await loadCasePage(page, plan, origin, 'details', { waitBudgetMs: 45000, requireMetadata: true });
  const [identity, caseRecord] = await Promise.all([readIdentity(page), readCaseDetail(page, plan.routeId)]);
  if (caseRecord.routeId !== plan.routeId || String(caseRecord.caseId) !== String(plan.caseId) || identity.caseId !== String(plan.caseId)) {
    throw reviewError('CASE_IDENTITY_CHANGED');
  }
  if (caseRecord.customer.toLowerCase() !== String(plan.customer).toLowerCase()) {
    throw ineligibleError('CASE_CUSTOMER_IDENTITY_MISMATCH');
  }
  if (caseRecord.status !== 'Open' || identity.status !== 'Open') {
    throw ineligibleError('CASE_NOT_OPEN');
  }
  const currentTags = Array.isArray(caseRecord.tags) ? caseRecord.tags.map(String) : [];
  const removeSet = new Set((tagsPolicy.remove || []).map(t => String(t).trim().toLowerCase()).filter(Boolean));
  const next = currentTags.filter(t => !removeSet.has(t.trim().toLowerCase()));
  for (const t of (tagsPolicy.add || []).map(x => String(x).trim()).filter(Boolean)) {
    if (!next.some(e => e.trim().toLowerCase() === t.toLowerCase())) next.push(t);
  }
  const beforeNorm = currentTags.map(t => t.trim().toLowerCase()).sort();
  const targetNorm = next.map(t => t.trim().toLowerCase()).sort();
  if (JSON.stringify(beforeNorm) === JSON.stringify(targetNorm)) {
    return { state: 'TAGS_VERIFIED', caseId: plan.caseId, changed: false, tags: currentTags, observedAt: now() };
  }
  const updatableTags = page.locator('updatable-tags');
  if (await updatableTags.count() === 1) {
    await updatableTags.locator('span[ng-mouseenter]').first().hover({ force: true }).catch(() => {});
    await page.evaluate(() => {
      const el = document.querySelector('updatable-tags i[ng-click="edit()"], updatable-tags a[uib-tooltip="edit"]');
      el?.click();
    });
    await updatableTags.locator('tags-input input.input, tags-input .tags input').first().waitFor({ state: 'visible', timeout: 8000 }).catch(async () => {
      await page.evaluate(() => {
        const host = document.querySelector('updatable-tags span[ng-click*="edit"], updatable-tags i[ng-click="edit()"]');
        host?.click();
        const scope = window.angular?.element(document.querySelector('updatable-tags'))?.isolateScope?.() || window.angular?.element(document.querySelector('updatable-tags'))?.scope?.();
        if (scope && typeof scope.edit === 'function') { scope.$apply(() => scope.edit()); }
      });
    });
    await updatableTags.locator('tags-input input.input, tags-input .tags input').first().waitFor({ state: 'visible', timeout: 8000 }).catch(() => {});
  }
  const tagsHost = page.locator('updatable-tags tags-input, tags-input[ng-model*="tags"], .case-tags tags-input').first();
  if (await tagsHost.count() !== 1) throw reviewError('CASE_TAGS_EDITOR_NOT_UNIQUE');
  await beforeMutation();
  const input = tagsHost.locator('input.input, .tags input').first();
  if (!(await input.isVisible().catch(() => false))) throw reviewError('CASE_TAGS_EDITOR_NOT_VISIBLE');
  const removeButtons = tagsHost.locator('.tag-item a.remove-button');
  for (let i = await removeButtons.count() - 1; i >= 0; i--) {
    await removeButtons.nth(i).click({ timeout: 5000, force: true }).catch(() => {});
  }
  for (const tag of next) {
    await input.click({ timeout: 5000, force: true });
    await input.fill(tag);
    await input.press('Enter');
  }
  if (await updatableTags.count() === 1) {
    const saveTagsBtn = updatableTags.locator('span[ng-click="update()"]').first();
    if (await saveTagsBtn.count() === 1) await saveTagsBtn.click({ timeout: 10000, force: true }).catch(() => {});
  }
  const deadline = Date.now() + 30000;
  while (Date.now() < deadline) {
    const updated = await readCaseDetail(page, plan.routeId).catch(() => null);
    if (updated) {
      const updatedNorm = (updated.tags || []).map(t => String(t).trim().toLowerCase()).sort();
      if (JSON.stringify(updatedNorm) === JSON.stringify(targetNorm)) {
        return { state: 'TAGS_VERIFIED', caseId: plan.caseId, changed: true, tags: updated.tags, observedAt: now() };
      }
    }
    await pause(800);
  }
  throw Object.assign(Error('CASE_TAGS_UPDATE_READBACK_UNRESOLVED'), { uncertain: true });
}

