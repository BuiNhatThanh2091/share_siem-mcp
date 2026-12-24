import {xsiamGrid} from '../edge-extension/xsiamGrid.mjs';
import {extensionCommand} from './extension-bridge.mjs';
import {withPages} from './cases.mjs';
import {collectGridInventory} from '../vendor/soc-mcp-lite-next/src/xsiam-issue-inventory.mjs';
import {setTimeout as wait} from 'node:timers/promises';

function compact(d,id){
 const time=d.source_insert_ts??d.event_timestamp??d.detection_timestamp;
 const ms=Number(time)||Date.parse(time);
 return {issueId:String(id),name:d.alert_name,description:d.alert_description,
 time:Number.isFinite(ms)?(ms<1e11?ms*1000:ms):null,
 rule:d.matching_service_rule_id||d.rule_id,host:d.agent_hostname||d.host_name||d.agent_id,
 user:d.user_name||d.actor_effective_username,causality:d.causality_id||d.actor_process_causality_id,
 product:d.source||d.product||d.alert_source,updated:d.last_modified_ts||d.updated_at||d.modification_time,
 status:d.status,severity:d.severity,eventCount:d.event_count};
}
async function grid(p){
 return p.evaluate(xsiamGrid);
}
export async function issues({limit=10,offset=0,fullScan=false,refresh=false,windowMinutes,asOf,browserSource}={}){
 const read=async pages=>{
 const p=pages.find(t=>/^https:\/\/your-xsiam\.xdr\.sg\.paloaltonetworks\.com\/issues\/?(?:[?#]|$)/.test(t.url()));
 if(!p)throw Error('ISSUES_TAB_REQUIRED');
 const before=await grid(p),url=p.url();
 if(refresh){
 await p.reload({waitUntil:'domcontentloaded',timeout:60000});
 await p.waitForFunction(()=>document.querySelector('.ag-center-cols-container .ag-row')||/\b0 results/i.test(document.body.innerText),null,{timeout:45000});
 await wait(800);
 }
 const current=refresh?await grid(p):before;
 if(url!==p.url()||before.filter!==current.filter)throw Error('ISSUES_FILTER_CHANGED');
 const fallback=current.rows?null:await collectGridInventory(p,{maxSteps:fullScan?600:Math.max(12,Math.ceil((offset+limit)/3))});
 return {before,current,fallback};
 };
 
 const snapshot=browserSource==='edge_extension'?await extensionCommand({operation:'xsiam_grid',refresh,fullScan}):null;
 if(snapshot&&!snapshot.rows)throw Object.assign(Error('EDGE_EXTENSION_XSIAM_GRID_INCOMPLETE'),{details:{serverMessage:snapshot.diagnostic?JSON.stringify(snapshot.diagnostic):undefined}});
 const {before,current,fallback}=snapshot?{before:snapshot,current:snapshot,fallback:null}:await withPages(read);
 const source=current.rows??fallback.rows;
 const rows=[...new Map(source.map(r=>[String(r.issueId),compact(r.data||{},r.issueId)])).values()];
 const total=current.total??fallback?.uiTotalCount;
 const missing=rows.filter(r=>!r.time).map(r=>r.issueId);
 const end=asOf??Date.now(),start=end-windowMinutes*60000;
 const selected=windowMinutes?rows.filter(r=>r.time&&r.time>=start&&r.time<=end):rows;
 const filtersUnchanged=snapshot?snapshot.filterChanged!==true:fallback?.filtersUnchanged!==false;
 const coverageVerified=filtersUnchanged&&!snapshot?.totalChanged&&total===rows.length&&(!windowMinutes||!missing.length);
 return {view:'current',source:current.rows?'filtered grid':'rendered grid',offset,uiTotal:total,scanned:rows.length,
 coverageVerified,filtersUnchanged,filterTextVerified:!!before.filter,missingTimeIds:missing,
 ...(snapshot?.partial&&snapshot?.diagnostic?{diagnostic:snapshot.diagnostic}:{}),
 ...(windowMinutes?{from:start,to:end,windowCount:selected.length}:{}),
 hasMore:offset+limit<selected.length,rows:selected.slice(offset,offset+limit)};
}
