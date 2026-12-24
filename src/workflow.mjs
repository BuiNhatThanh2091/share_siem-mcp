import {compareAssessment} from './assessment.mjs';
import {exclusive} from './lock.mjs';
import {hash,atomic,remember,read as load,save as store} from './journal.mjs';
import {randomUUID} from 'node:crypto';
import {writeHivePlan,inspectCase,withPages,resolveCase,casePriority,assignedToMe} from './cases.mjs';
import {worker} from './background.mjs';
import {investigate} from './investigate.mjs';
import {fillDescription} from '../vendor/soc-mcp-lite-next/src/thehive.mjs';
import {permitInvestigatedFill} from '../vendor/soc-mcp-lite-next/src/investigation-gate.mjs';
import {readFileSync} from 'node:fs';

const template=readFileSync(new URL('../case-template.txt',import.meta.url),'utf8').trim().replace(/\r/g,'');
export const sop=()=>({guide:readFileSync(new URL('../INVESTIGATION.md',import.meta.url),'utf8'),template});
import {validateDescriptionV10V11} from '../vendor/soc-mcp-lite-next/src/mode-b.mjs';
const origin='https://sirpmain.your-domain.example.com';
const fields=['priority','verdict','attack','outcome','impact','risk','next','recommendation','when','what','protection','where','how','who','evidence'];
const fingerprint=({caseRecord:c,inventory:i})=>JSON.stringify([c.caseId,c.routeId,c.customer,c.owner,c.title,c.status,c.severity,c.tags,c.description,i.alerts.map(a=>hash(a)).sort()]);
export function checkRegular(c){
 if(!Array.isArray(c.tags))throw Error('CASE_TAGS_UNVERIFIED');
 if(c.tags.some(t=>t.trim().toLowerCase()==='noibo'))throw Error('NOIBO_USE_EXISTING_WORKFLOW');
 if(c.status!=='Open'||!c.owner||!c.customer||!c.routeId||typeof c.description!=='string')throw Error('CASE_NOT_READY');
}
export function render(values,records){
 const v={...values,how:values.what};
 for(const k of fields.slice(0,-1)){
 if(!v[k]?.trim()||/[\r\n]/.test(v[k]))throw Error('REQUIRED_FIELD_'+k);
 }
 let n=0;
 const raw=records.map(r=>r.platform+' '+r.id+' | '+r.excerpt).join('\n    - ');
 const draft=template.split('\n').map(line=>{
 if(!line.startsWith('- **'))return line;
 const key=fields[n++];
 return line.slice(0,line.lastIndexOf('**')+2)+(['recommendation','evidence','who'].includes(key)?'\n    - ':' ')+(key==='evidence'?raw:v[key].trim());
 }).join('\n');
 const check=validateDescriptionV10V11(draft,v.priority);
 if(!check.valid)throw Error(check.errors[0]);
 return draft;
}
export function evidenceRow(result,index){
 const r=result.events?.[index];
 if(!r||!Number.isInteger(index)||index<0)throw Error('SELECT_TRACE_ROW');
 const data=r._source||r;
 const parts=[];
 function add(o,p=''){
 for(const [k,v] of Object.entries(o)){
 if(/secret|token|password|cookie|authorization|command_line|payload|message|script|^raw$/i.test(k))continue;
 if(v&&typeof v==='object'&&!Array.isArray(v)){add(v,p+k+'.');continue}
 if(v!=null&&String(v).trim()&&String(v).length<=140)parts.push(p+k+'='+String(v).replace(/[\r\n]/g,' '));
 }
 }
 add(data);
 if(parts.length<2)throw Error('TRACE_ROW_INSUFFICIENT');
 return {platform:result.platform,id:result.id,excerpt:parts.slice(0,12).join(' | ')};
}
export function makeWorkflow({inspect=inspectCase,read=investigate,write=save,persist=false}={}){
 const memory=new Map();
 // Persist case evidence only where retention and the account boundary are configured.
 const durable=persist&&process.env.SIEM_ACCOUNT_SCOPE&&process.env.SIEM_CASE_TTL_SECONDS;
 const ttl=Number(durable||900)*1000;
 if(!Number.isSafeInteger(ttl)||ttl<=0)throw Error('INVALID_CASE_TTL');
 const key=id=>['case-session',id];
 function get(id){
   if(!id)return;
   const s=durable?load(key(id)):memory.get(id);
   if(!s||s.consumed||s.expires<=Date.now())return;
   if(durable)s.results=new Map(s.results);
   return s;
 }
 function checkpoint(id,s){
   if(!durable){memory.set(id,s);return}
   const saved=store(key(id),{...s,results:[...s.results]});
   s.revision=saved.revision;
 }
 async function workflow({step,caseId,customer,investigationId,reference,references,classification,closeSummary,query,viewId,ancestorId,minutes,analysis,findings,previewId,refresh=false,skipTrace=false,browserSource}){
 browserSource??=get(investigationId)?.browserSource;
 const target={caseId,customer,operation:'inventory',browserSource};
 if(step==='guide')return sop();
 if(!caseId||!customer)throw Error('CASE_ID_CUSTOMER_REQUIRED');
 if(step==='begin'){
 const first=await inspect({...target,operation:'snapshot'});
 checkRegular(first.caseRecord);
 const snap=await inspect(target);
 checkRegular(snap.caseRecord);
 const all = snap.inventory.alerts;
 const known = new Set(all.map(a=>a.alertId));
 if(known.size!==all.length||all.some(a=>!a.alertId))throw Error('REFERENCE_SET_INVALID');
 const selected = new Set(references ?? known);
 const items = all.filter(a=>selected.has(a.alertId));
 const coverage = {
   total:snap.inventory.totalAlerts, read:known.size, selected:items.length,
   unread:Math.max(0,snap.inventory.totalAlerts-known.size),
   inventoryComplete:snap.inventory.inventoryComplete && known.size===snap.inventory.totalAlerts,
   missingIds:[...selected].filter(id=>!known.has(id)),
   outsideScope:all.filter(a=>!selected.has(a.alertId)).map(a=>a.alertId)
 };
 const partial = !coverage.inventoryComplete || coverage.missingIds.length>0 || coverage.outsideScope.length>0;
 const id=randomUUID();
 if(memory.size>=32)memory.delete(memory.keys().next().value);
 checkpoint(id,{expires:Date.now()+ttl,skipTrace,browserSource,snap,items,coverage,partial,explicitScope:Boolean(references),key:fingerprint(snap),results:new Map(),caseId,customer});
 const assessment=persist?compareAssessment({platform:'thehive',tenant:customer,id:String(caseId)},fingerprint(snap)):undefined;
 return {coverage,priority:casePriority(snap.caseRecord.severity),assignee:snap.assignee,assignedToMe:assignedToMe(snap.assignee),assessment,investigationId:id,case:snap.caseRecord,alerts:items,links:snap.links,next:skipTrace?'fill':'trace',required:skipTrace?[]:items.map(a=>a.alertId),instructions:skipTrace?'Explicit exception. Pass skipTrace again for fill.':'Trace by default. Fill directly when requested. Preview only on request.'};
 }
 const s=get(investigationId);
 if(!s||s.caseId!==caseId||s.customer!==customer)throw Error('BEGIN_CASE_INVESTIGATION_FIRST');
 if((s.browserSource??'cdp')!==(browserSource??'cdp'))throw Error('INVESTIGATION_SOURCE_CHANGED');
 const alerts=s.items;
 if(step==='resume'){
   const live=await inspect(target);
   checkRegular(live.caseRecord);
   if(fingerprint(live)!==s.key||live.inventory.totalAlerts!==s.coverage.total)throw Error('CASE_CHANGED_RESTART');
   return {investigationId,coverage:s.coverage,completed:[...s.results.keys()],missing:alerts.filter(a=>!s.results.has(a.alertId)).map(a=>a.alertId),expires:s.expires};
 }
 if(step==='trace'){
 const item=alerts.find(a=>a.alertId===reference);
 if(!item)throw Error('REFERENCE_NOT_IN_CASE');
 s.preview=null;
 s.results.delete(reference); checkpoint(investigationId,s);
 const r=await read(customer,item,{query,viewId,ancestorId,minutes,refresh,browserSource});
 if(!r.source||r.id!==reference||!r.events?.length||r.truncated||r.hasMore){
 return {state:'NEED_EVIDENCE',reason:r.truncated||r.hasMore?'TRACE_PARTIAL':r.state||'NO_CORRELATED_EVENTS',reference,source:r.source,parents:r.parents,anchors:r.anchors,next:'trace'};
 }
 s.preview=null; s.results.set(reference,r); checkpoint(investigationId,s);
 const missing=alerts.filter(a=>!s.results.has(a.alertId)).map(a=>a.alertId);
 const tenant=r.spaceUrl||customer;
 const assessment=persist?compareAssessment({platform:r.platform,tenant,id:reference},r):undefined;
 if(assessment&&(r.truncated||refresh))assessment.reusable=false;
 return {state:'REVIEW_EVENTS',assessment,result:r,missing,next:missing.length?'trace':'fill'};
 }
 if(!['preview','fill','fill_close'].includes(step))throw Error('INVALID_STEP');
 const missing=alerts.filter(a=>!s.results.has(a.alertId)).map(a=>a.alertId);
 const closing=step==='fill_close';
 if (closing) {
   if (!assignedToMe(s.snap.assignee)) throw Error('ASSIGN_TO_ME_REQUIRED');
   if (!classification || !closeSummary?.trim()) throw Error('CLOSE_DETAILS_REQUIRED');
 }
 const usingPreview=step==='fill'&&previewId!==undefined;
 if(usingPreview&&s.preview?.id!==previewId)throw Error('PREVIEW_ID_MISMATCH');
 const waived=skipTrace===true && s.skipTrace===true && !closing;
 if(skipTrace&&!s.skipTrace&&!closing)throw Error('SKIP_TRACE_SCOPE_CHANGED');
 if(closing&&s.partial)throw Error('FULL_COVERAGE_REQUIRED');
 const incomplete = !alerts.length || missing.length || s.coverage.missingIds.length ||
   (!s.coverage.inventoryComplete && !s.explicitScope);
 if (!waived && incomplete) {
   return {state:closing?'TRACE_REQUIRED_FOR_CLOSE':'NEED_EVIDENCE',coverage:s.coverage,missing,next:'trace'};
 }
 if (usingPreview && s.preview.skipTrace!==waived)throw Error('PREVIEW_SCOPE_CHANGED');
 let draft;
 if(usingPreview){
 draft=s.preview.draft;
 }else{
 if(!analysis)throw Error('ANALYSIS_REQUIRED');
 if(findings&&(new Set(findings.map(f=>f.reference)).size!==findings.length||findings.some(f=>!alerts.some(a=>a.alertId===f.reference))))throw Error('FINDING_SCOPE_MISMATCH');
 analysis={...analysis,priority:casePriority(s.snap.caseRecord.severity)};
 const records=[];
 for(const a of alerts){
 const r=s.results.get(a.alertId);
 if(!r)continue;
 const f=findings?.find(x=>x.reference===a.alertId);
 if(f?.eventIndex!=null||r.events.length===1){
 records.push(evidenceRow(r,f?.eventIndex??0));
 }else{
 throw Error('EVENT_INDEX_REQUIRED');
 }
 }
 if(missing.length||!alerts.length){
 records.push({platform:'TheHive',id:String(caseId),excerpt:'Theo yêu cầu, chưa đối chiếu SIEM cho '+(missing.join(', ')||'case này')+'.'});
 }
 if(s.partial)records.push({platform:'TheHive',id:String(caseId),
   excerpt:'Phạm vi đã chọn '+alerts.length+' Reference, đã đọc '+s.coverage.read+'/'+s.coverage.total+' Alert. Chưa đọc '+s.coverage.unread+'.'});
 draft=render(analysis,records);
 }
 if(step==='preview'){
 s.preview={id:randomUUID(),draft,skipTrace:waived,analysis}; checkpoint(investigationId,s);
 return {state:'PREVIEW_ONLY',coverage:s.coverage,previewId:s.preview.id,descriptionDraft:draft,findings,untraced:missing,next:'Fill only if requested. Leaves case open.'};
 }
 const live=await inspect(target);
 checkRegular(live.caseRecord);
 if(live.inventory.totalAlerts!==s.coverage.total||fingerprint(live)!==s.key)throw Error('CASE_CHANGED_RESTART');
 if(closing&&!assignedToMe(live.assignee))throw Error('ASSIGN_TO_ME_REQUIRED');
 const mutation=['case-write',customer.toLowerCase(),caseId];
 if(persist)atomic(()=>{
   if(load(mutation)?.pending)throw Error('CASE_RECONCILE_REQUIRED');
   if(durable)store(key(investigationId),{consumed:true,revision:s.revision});
   store(mutation,{pending:true,step,at:Date.now(),fingerprint:hash(s.key)});
 });
 memory.delete(investigationId);
 const result = closing
   ? await resolveCase({browserSource,caseId,customer,owner:live.caseRecord.owner,descriptionDraft:draft,classification,closeSummary},live.caseRecord)
   : await write(live.caseRecord,draft,browserSource);
 if(persist){
 if(result.verified!==true&&!/VERIFIED/.test(result.state??''))throw Error('CASE_RECONCILE_REQUIRED');
 store(mutation,{pending:false,at:Date.now()});
 const after={...live,caseRecord:{...live.caseRecord,description:draft}};
 if(closing)Object.assign(after.caseRecord,{status:'Resolved',severity:result.severity});
 remember('thehive',customer,caseId,hash(fingerprint(after)),{state:result.state,partial:s.partial,coverage:s.coverage,classification:closing?classification:undefined,descriptionDraft:draft,analysis:usingPreview?s.preview.analysis:analysis,untraced:missing,skipTrace:waived});
 }
 return {...result,coverage:s.coverage,untraced:missing,skipTrace:waived};
 };
 const dispatch=a=>persist&&a.investigationId?exclusive(['case',a.customer,a.caseId],()=>workflow(a)):workflow(a);
 dispatch.source=id=>get(id)?.browserSource;
 return dispatch;
}
async function save(c,descriptionDraft,browserSource){
 const plan={caseId:String(c.caseId),routeId:c.routeId,customer:c.customer,title:c.title,ownerLogin:c.owner,action:'FILL_ONLY',descriptionBefore:c.description,descriptionDraft};
 permitInvestigatedFill(plan);
 if(browserSource==='edge_extension')return writeHivePlan(plan,c);
 return withPages(async pages=>{
 const tab=pages.find(p=>p.url().startsWith(origin+'/index.html'));
 if(!tab)throw Error('THEHIVE_TAB_REQUIRED');
 const page=await worker(tab);
 try{return await fillDescription(page,plan,origin)}finally{await page.close()}
 });
}
export const workflow=makeWorkflow({persist:true});


