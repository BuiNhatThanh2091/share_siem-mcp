import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {fileURLToPath} from 'node:url';
import {chromium} from 'playwright';
import {setTimeout as delay} from 'node:timers/promises';
let connection,opening;
export function diagnostic(e){
 const msg=String(e?.message??e);
 if(/^(EDGE_EXTENSION_|THEHIVE_READ_)[A-Z0-9_]+$/.test(msg))return msg;
 if(/ECONNREFUSED|connectOverCDP|ECONNRESET|browser has been closed|Target closed|connection closed|disconnected/i.test(msg))return 'EDGE_CONNECTION_LOST';
 if(/execution context was destroyed|frame was detached|navigation|target page|page closed/i.test(msg))return 'EDGE_TAB_CHANGED';
 if(/timeout|timed out|AbortError/i.test(msg))return 'SIEM_TIMEOUT';
 if(/failed to fetch|networkerror|ERR_NETWORK/i.test(msg))return 'SIEM_NETWORK_ERROR';
 const code=msg.match(/(?:^|: )([A-Za-z_]+(?:_\d+)?)(?=:|$)/)?.[1];
 return code??('SIEM_'+(e?.name??'ERROR').replace(/\W/g,'').toUpperCase());
}
export async function retryRead(fn){
 for(let i=0;;i++){
   try{return await fn(i)}
   catch(e){
     const code=diagnostic(e);
     if(i>=2||!(/^(EDGE_CONNECTION_LOST|EDGE_TAB_CHANGED|SIEM_TIMEOUT|SIEM_NETWORK_ERROR|SIEM_REQUEST_FAILED|SIEM_TAB_REQUIRED|ELASTIC_SPACE_CHANGED|(?:elk|qr)_HTTP_50[234])$/.test(code)))throw Error(code,{cause:e});
     await delay(500*(i+1));
   }
 }
}
export async function edge(){
 if(connection?.isConnected())return connection;
 if(!opening)opening=retryRead(async attempt=>{
   let b;
   try{
     b=await chromium.connectOverCDP('http://127.0.0.1:43139',{timeout:6000,noDefaults:true});
   }catch(e){
     if(attempt===0&&/ECONNREFUSED/.test(e.message)){
       try{
         await promisify(execFile)('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',fileURLToPath(new URL('../start-profile.ps1',import.meta.url))],{windowsHide:true,timeout:40000});
       }catch(cause){throw Error('EDGE_PROFILE_RESTORE_FAILED',{cause})}
     }
     throw e;
   }
   connection=b;
   b.once('disconnected',()=>{if(connection===b)connection=null});
   return b;
 }).finally(()=>{opening=null});
 return opening;
}
export async function detachEdge(){
 const b=connection??await opening?.catch(()=>null);
 await b?.close().catch(()=>{});
}
