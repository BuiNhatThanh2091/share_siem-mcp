import {Client} from '@modelcontextprotocol/sdk/client/index.js';
import {StdioClientTransport} from '@modelcontextprotocol/sdk/client/stdio.js';
import {fileURLToPath} from 'node:url';
import {join} from 'node:path';

// All clients share the Falcon profile. Finish each CID-dependent request before switching.
import {exclusive} from './lock.mjs';
let pending = Promise.resolve();
export function falcon(fn) {
  const result = pending.then(() => exclusive('falcon-profile',()=>withClient(fn)));
  pending = result.catch(() => {});
  return result;
}

async function withClient(fn){
 const cwd=process.env.CS_MCP_HOME||fileURLToPath(new URL('../../../MCP/CS_MCP/',import.meta.url));
 const client=new Client({name:'siem-investigation',version:'1'});
 const transport=new StdioClientTransport({command:join(cwd,'.venv','Scripts','python.exe'),args:['-m','cs_mcp.server'],cwd,stderr:'ignore'});
 try{
 await client.connect(transport);
 const allowed=['cs_list_cids','cs_session_status','cs_get_detection_details','cs_event_search',
   'cs_login','cs_switch_cid','cs_list_detections'];
 const tools=(await client.listTools()).tools.map(x=>x.name);
 const available=allowed.filter(x=>tools.includes(x));
 const call=async(name,args={})=>{
 if(!available.includes(name))throw Error('CS_MCP_TOOL_MISSING');
 let timeout = 120000;
 if (name==='cs_login') timeout=(args.timeout_seconds+45)*1000;
 if (name==='cs_event_search') timeout+=1500*(args.max_polls??10);
 const r=await client.callTool({name,arguments:args},undefined,{timeout});
 if(r.isError)throw Error('CS_MCP_REQUEST_FAILED');
 const value=r.structuredContent??JSON.parse(r.content[0].text);
 const result=value.result??value;
 if(result.ok===false) {
   if(result.status_code===401)throw Error('CS_LOGIN_REQUIRED');
   if(result.status_code===403)throw Error('CS_ACCESS_DENIED');
   throw Error('CS_REQUEST_FAILED_'+name.toUpperCase());
 }
 return result;
 };
 const result=await fn(call,available);
 if(result?.cid){
   const status=await call('cs_session_status');
   if(!status.session_alive||status.current_cid!==result.cid)throw Error('CS_CID_CHANGED');
 }
 return result;
 }finally{await client.close()}
}
let signingIn = false;
let loginError;

function session(status) {
  return {
    sessionAlive:status.session_alive===true,
    currentCid:status.current_cid ?? null,
    reason:status.reason ?? (status.session_alive ? undefined : 'LOGIN_REQUIRED'),
    cached:status.cached_hot===true
  };
}

export function csStatus() {
  if (signingIn) return {state:'LOGIN_IN_PROGRESS',sessionAlive:false};
  return falcon(async (call,tools) => ({
    tools,...session(await call('cs_session_status')),loginError
  }));
}

function login(timeout=300) {
  if (!signingIn) {
    signingIn=true;
    loginError=undefined;
    falcon(async call => {
      const status=await call('cs_session_status');
      if (!status.session_alive) {
        const result=await call('cs_login',{timeout_seconds:timeout});
        if (!result.session_alive) loginError='CS_LOGIN_INCOMPLETE';
      }
    }).catch(() => {loginError='CS_LOGIN_FAILED'}).finally(() => {signingIn=false});
  }
  return {state:'LOGIN_IN_PROGRESS',next:'Check soc_cs_status after Chrome SSO/MFA'};
}

async function customerContext(call,customer,change=false) {
  const status=await call('cs_session_status');
  if (!status.session_alive) throw Error('CS_LOGIN_REQUIRED');
  const list=await call('cs_list_cids');
  const aliases=list.static_cids ?? [];
  if (!customer) throw Error('CS_CUSTOMER_REQUIRED');
  const alias=customer.trim().toLowerCase();
  const cid=aliases.find(item=>item.alias.toLowerCase()===alias)?.cid ??
    (/^[a-f0-9]{32}$/i.test(alias) ? alias : null);
  if (!cid) throw Error('CS_UNKNOWN_CUSTOMER_ALIAS');
  if (change && list.current_cid!==cid) {
    await call('cs_switch_cid',{cid});
    const after=await call('cs_session_status');
    if (!after.session_alive || after.current_cid!==cid) throw Error('CS_CID_SWITCH_UNVERIFIED');
  } else if (list.current_cid!==cid) throw Error('CS_CUSTOMER_CID_REQUIRED');
  return cid;
}

function eventTime(input) {
  if (!input) throw Error('CS_TIME_REQUIRED');
  if (/^([0-9]+[smhd]?|now)$/.test(input)) return input;
  const ms=Date.parse(input);
  if (!Number.isFinite(ms)) throw Error('CS_INVALID_TIME');
  return String(ms);
}

export function crowdstrike(args) {
  const {operation,customer,ids,filter,sort,limit=50,offset=0,query,from,to,repo}=args;
  if (operation==='login') return login(args.timeoutSeconds);
  if (signingIn) return {state:'LOGIN_IN_PROGRESS'};
  return falcon(async call=>{
    if (operation==='cids') {
      const status=await call('cs_session_status');
      if (!status.session_alive) throw Error('CS_LOGIN_REQUIRED');
      const list=await call('cs_list_cids');
      return {currentCid:list.current_cid,aliases:list.static_cids,customers:list.data?.resources};
    }
    const cid=await customerContext(call,customer,operation==='switch');
    if (operation==='switch') return {currentCid:cid};
    if (operation==='detections') {
      const response=await call('cs_list_detections',{fql_filter:filter,sort,limit,offset});
      return {cid,offset,limit,data:response.data};
    }
    if (operation==='details') {
      if (!ids?.length) throw Error('CS_DETECTION_IDS_REQUIRED');
      const details=await call('cs_get_detection_details',{composite_ids:ids});
      const rows=details.data?.resources ?? [];
      if (rows.some(row=>row.cid!==cid)) throw Error('CS_DETECTION_UNVERIFIED');
      return {cid,rows,missing:ids.filter(id=>!rows.some(row=>row.composite_id===id))};
    }
    if (!query) throw Error('CS_QUERY_REQUIRED');
    const {data}=await call('cs_event_search',{
      query,start:eventTime(from),end:eventTime(to),repo,max_polls:args.maxPolls
    });
    const events=data?.events ?? [];
    if (events.some(row=>row.cid && row.cid!==cid)) throw Error('CS_EVENT_CID_MISMATCH');
    return {cid,done:data?.done===true,cancelled:data?.cancelled===true,
      events:events.slice(0,limit),truncated:events.length>limit};
  });
}

export function csTrace(customer,id,{minutes=15,limit=100}={}) {
 return falcon(async call=>{
 const cid=await customerContext(call,customer);
 const details=await call('cs_get_detection_details',{composite_ids:[id]});
 const d=details.data?.resources?.find(d=>d.composite_id===id);
 if(!d||d.cid!==cid)throw Error('CS_DETECTION_UNVERIFIED');
 const aid=d.device?.device_id||d.aid;
 const t=Date.parse(d.timestamp||d.created_timestamp);
 if(!/^[a-f0-9]{32}$/i.test(aid)||!Number.isFinite(t))throw Error('CS_ANCHOR_MISSING');
 const windowMs=minutes*60000;
 const query='aid="'+aid+'" | head('+limit+')';
 const data=(await call('cs_event_search',{query,start:String(t-windowMs),end:String(t+windowMs)})).data;
 if(!data?.done||data.cancelled)throw Error('CS_SEARCH_INCOMPLETE');
 if(data.events?.some(x=>x.cid&&x.cid!==cid))throw Error('CS_EVENT_CID_MISMATCH');
 const events=(data.events||[]).filter(x=>x.aid===aid&&Math.abs(Number(x['@timestamp'])-t)<=windowMs&&(!x.cid||x.cid===cid));
 return {platform:'crowdstrike',id,cid,source:{timestamp:d.timestamp||d.created_timestamp,name:d.name,aid,host:d.device?.hostname},events,query,truncated:data.events?.length>=limit};
 });
}
