import {qrArielPage} from '../edge-extension/qrArielPage.mjs';
import {extensionSource} from './extension-source.mjs';
import {remote} from './remote.mjs';
import {qrRpc} from './qr-rpc.mjs';

export function queryText({query,id,start,stop,limit=25}){
 if(query){
 if(id!==undefined||start!==undefined||stop!==undefined)throw Error('CHOOSE_QUERY_OR_OFFENSE');
 const q=query.trim().replace(/;$/,'');
 if(!/^select\s/i.test(q)||!/\bfrom\s+(events|flows)\b/i.test(q)||/[;]|--|\/\*|\binto\b/i.test(q))throw Error('AQL_SELECT_REQUIRED');
 return q;
 }
 if(!id||!start||!stop||start>=stop)throw Error('OFFENSE_AND_TIMES_REQUIRED');
 return "SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS ts, QIDNAME(qid) AS event_name, sourceip, destinationip, username, LOGSOURCENAME(logsourceid) AS log_source FROM events WHERE INOFFENSE("+id+") ORDER BY starttime DESC LIMIT "+limit+" START '"+start+"' STOP '"+stop+"'";
}

export async function ariel(args){
 const query=queryText(args);
 if(args.browserSource==='edge_extension'){
  if(!args.qradarOrigin)throw Error('EDGE_EXTENSION_TARGET_REQUIRED');
  return (await extensionSource('qradar',args.qradarOrigin)).ariel(query,args.page??1,args.limit??100);
 }
 const client=await remote('qr');
 try{
 const result=await client.tab.evaluate(qrArielPage,{origin:new URL(client.tab.url()).origin,query,page:args.page??1,limit:args.limit??100});
 if(result.error)throw Error(result.error);
 return result;
 }finally{await client.close()}
}
export async function qrWeb({operation,id,limit=20,minutes=60,browserSource,qradarOrigin}){
 const ext=browserSource==='edge_extension'?await extensionSource('qradar',qradarOrigin):null;
 const client=ext?{recentEvents:ext.recentEvents,closeProbe:ext.closeProbe,close:async()=>{}}:await remote('qr');
 try{
 if(operation==='close_probe'){
 if(!ext)throw Error('EDGE_EXTENSION_REQUIRED');
 return await ext.closeProbe(id);
 }
 if(operation==='offenses'){
 if(ext)return {source:'QRadar JSON-RPC recent offenses',offenses:await ext.recentList(limit)};
 const {offenses}=await qrRpc(client.tab,'Sem.getMostRecentOffensesList');
 return {source:'QRadar JSON-RPC recent offenses',offenses:offenses.slice(0,limit)};
 }
 const offense=await client.recentEvents(id);
 if(operation==='offense')return offense;
 const end=offense.endTime;
 if(!Number.isSafeInteger(end))throw Error('OFFENSE_TIME_UNAVAILABLE');
 const start=end-minutes*60000;
 const query="SELECT starttime, QIDNAME(qid) AS event_name, sourceip, destinationip, username, LOGSOURCENAME(logsourceid) AS log_source FROM events WHERE INOFFENSE("+id+") ORDER BY starttime DESC LIMIT "+limit+" START "+start+" STOP "+end;
 const result=await ariel({query,limit,browserSource,qradarOrigin});
 return {id,start,end,offense,...result,events:result.rows};
 }finally{await client.close()}
}

