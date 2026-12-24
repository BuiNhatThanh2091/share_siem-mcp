// Synthetic QRadar records. No operational configuration or customer identifiers.
import {registerHooks} from 'node:module';
import {pathToFileURL} from 'node:url';
import {Socket} from 'node:net';
import {resolve} from 'node:path';
export const queries=[];
export function fixtureSource(root,journal){
 const blocked=()=>{throw Error('OFFLINE_ONLY')};
 globalThis.fetch=blocked;
 const connect=Socket.prototype.connect;
 Socket.prototype.connect=function(...args){
   const first=Array.isArray(args[0])?args[0][0]:args[0];
   if(!first?.path?.startsWith('\\\\.\\pipe\\siem-'))blocked();
   return connect.apply(this,args);
 };
 globalThis.syntheticRead=async ({id,platform})=>{
   if(platform!=='qradar'||!/^([1-9][0-9]?|100)$/.test(id))throw Error('FIXTURE_SCOPE');
   queries.push(id);
   const first={starttime:1700000000000,'Event Name':'login',outcome:'failure','host.name':'fixture','process.name':'login'};
   const last={...first,starttime:first.starttime+1000};
   if(id==='50')last.outcome='success';
   if(id==='99'){last['host.name']='new';last['process.name']='child'}
   return {platform,source:'fixture',offense:{id,description:'fixture login',event_count:2},events:[first,last]};
 };
 const url=f=>pathToFileURL(resolve(root,'src',f+'.mjs')).href;
 process.env.SIEM_TEST_JOURNAL=journal;
 process.env.SIEM_ACCOUNT_SCOPE='offline';
 registerHooks({load(spec,ctx,next){
   if(spec===url('trace'))return {format:'module',shortCircuit:true,source:'export const trace=(a)=>globalThis.syntheticRead(a); export function traceCache(){throw Error("OFFLINE_ONLY")}'};
   const result=next(spec,ctx);
   if(spec===url('journal')){
     const source=String(result.source).replace("new URL('../data/',import.meta.url)",'new URL('+JSON.stringify(pathToFileURL(journal+'/').href)+')');
     if(source.includes("new URL('../data/'"))throw Error('UNSAFE_JOURNAL');
     return {...result,source};
   }
   return result;
 }});
 return url;
}

