import {xsiamStream} from '../edge-extension/xsiamStream.mjs';
import {extensionCommand} from './extension-bridge.mjs';
import {hidden} from './hidden.mjs';
import {withPages} from './cases.mjs';
import {transformXsiamQueryWithTimeRange} from '../vendor/soc-mcp-lite-next/src/xsiam-query-ui.mjs';
const origin='https://your-xsiam.xdr.sg.paloaltonetworks.com';
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
function session(fn,browserSource){
 if(browserSource==='edge_extension'){
  const post=(path,data)=>extensionCommand({operation:'xsiam_post',path,data});
  const stream=(threadId,prompt)=>extensionCommand({operation:'xsiam_stream',threadId,prompt});
  return fn(post,null,null,stream);
 }
 return withPages(async pages=>{
 const p=pages.find(t=>t.url().startsWith(origin+'/issues'));
 if(!p)throw Error('ISSUES_TAB_REQUIRED');
 // Use only the current tab's same-origin web request metadata. Never persist session headers.
 return hidden(p,async (source,meta)=>{ const names=['x-csrf-token','x-xsrf-token','x-requested-with','version','timezone','timeoffset'];
 const headers=Object.fromEntries(Object.entries(meta).filter(([k])=>names.includes(k)));
 async function post(path,data){
 if(!path.startsWith('/api/webapp/')&&!path.startsWith('/api/v1/agentix/'))throw Error('INVALID_OPERATION');
 const r=await source.context().request.post(origin+path,{headers:{...headers,Origin:origin,Referer:origin+'/dashboard'},data,timeout:30000,maxRedirects:0});
 if(!r.ok())throw Error('WEB_HTTP_'+r.status());
 return await r.json();
 }
 return await fn(post,source,headers);
 });
 });
}
export function xql({query,timeRange,limit=100,executionId,onStart,attempts=40,browserSource}){
 const {effectiveQuery:xql}=transformXsiamQueryWithTimeRange(query,timeRange);
 return session(async post=>{
 let id=executionId;
 if(!id){
 const start=await post('/api/webapp/xql/start_investigation',{
 input_dict:{query_definition_name:'XQL-QUERY-'+Date.now(),xql,run_in_background:false,schedule:null,notification_link:'xql/xql-search/_EXECUTION_ID_',tenants:[],query_editor:'xql'},
 timeframe:{relativeTime:86400000},ttl:'0',query_source_metadata:{source:'investigation'}});
 id=start.reply;
 if(typeof id!=='string'||!id)throw Error('XQL_START_FAILED');
 onStart?.(id);
 }
 for(let i=0;i<attempts;i++){
 await sleep(1500);
 const result=await post('/api/webapp/get_single_execution_data',{request_data:{execution_id:id}});
 const row=result.reply?.find(r=>r.execution_id===id);
 if(!row)continue;
 if(row.error||/FAIL|ERROR|CANCEL/.test(row.PANDA_STATUS)){
   const detail=typeof row.error==='string'?row.error:row.error?JSON.stringify(row.error):row.PANDA_STATUS;
   throw Object.assign(Error('XQL_EXECUTION_ERROR'),{details:{serverMessage:String(detail||'').slice(0,320)}});
 }
 if(row.PANDA_STATUS!=='STATUS_040_OK')continue;
 const meta={id,state:row.PANDA_STATUS,count:row.row_count,publicApi:row.is_public_api,source:'OCB Web endpoint'};
 if(Number(row.row_count)===0)return {...meta,rows:[]};
 const view=await post('/api/webapp/get_view_def?table_name=DDS&execution_id='+encodeURIComponent(id)+'&get_data=true',{});
 const rows=view[0]?.TABLE_DATA?.DATA;
 if(!Array.isArray(rows))throw Error('XQL_ROWS_UNAVAILABLE');
 return {...meta,rows:rows.slice(0,limit),truncated:rows.length>limit||row.row_count>Math.min(limit,rows.length)};
 }
 return {id,state:'PENDING'};
 },browserSource);
}

async function readStream(p,headers,threadId,prompt){
 return p.evaluate(xsiamStream,{headers,threadId,prompt});
}
export function agentic({prompt,readExisting=false,threadId,onStart,browserSource}){
 return session(async (post,p,headers,stream)=>{
 const read=stream??((id,text)=>readStream(p,headers,id,text));
 const path='/api/v1/agentix/chat/conversations';
 const data=await post(path,{search:null,conversation_id:threadId||null});
 if(readExisting||threadId){
 const matches=data.filter(x=>threadId?x.id===threadId:x.title?.startsWith(prompt.slice(0,25)));
 if(matches.length!==1)throw Error('AGENTIC_THREAD_NOT_UNIQUE');
 return read(matches[0].id,prompt);
 }
 const cfg=data.find(x=>x.agent?.name==='Endpoint Investigation'&&x.model_id);
 if(!cfg)throw Error('ENDPOINT_AGENT_CONFIG_REQUIRED');
 const id=crypto.randomUUID(),runId=crypto.randomUUID();
 onStart?.(id);
 const ack=await post(path+'/run',{threadId:id,runId,state:{},messages:[{id:crypto.randomUUID(),role:'user',content:prompt,metadata:{tanstack:{createdAt:new Date().toISOString()}}}],tools:[],context:[],forwardedProps:{agent_id:cfg.agent.id,model_id:cfg.model_id,ui_context:{page:{description:'Dashboard',value:'/dashboard'},entries:{}}}});
 if(ack.threadId!==id||ack.runId!==runId)return {state:'VERIFY_SUBMISSION',threadId:id};
 await sleep(2000);
 return read(id,prompt).catch(()=>({state:'PENDING',threadId:id}));
 },browserSource);
}





