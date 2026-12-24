import {hash} from './journal.mjs';

const uuid=/\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b/ig;
const fingerprint=x=>hash(x).slice(0,16);

// Compare operational fields. Raw documents are still used for risk detection and proof.
export function dimension(key,raw){
 const k=key.toLowerCase().replace(/[\s._-]/g,'');
 let v=raw.trim();
 if(/^(sourceip|srcip|cliip|sourceaddress)$/.test(k))return ['source',v.toLowerCase()];
 if(/logontype$/.test(k))return ['logonType',v];
 if(/^(hostname|agenthostname|computername)$/.test(k))return ['host',v.toLowerCase()];
 if(/^(urlquery|urloriginal|urlfull|requesturi|uri|reqpath)$/.test(k))return ['request',v];
 if(/^(?:source|src|local|actionlocal)port$/.test(k)||/(?:pid|guid|timestamp|eventcount|requestid|sessionid|entityid)$/.test(k))return;
 if(/commandline$|^cmd$|^command$/.test(k)){
   v=v.replace(/(--?(?:request|session|job|run|correlation)[-_]?id[= ]+)(?:[0-9a-f-]+)\b/ig,'$1<id>')
      .replace(uuid,'<uuid>');
   return [k.includes('parent')?'parentCommand':'command',v];
 }
 if(/process.*(?:name|executable)$/.test(k))return [k.includes('parent')?'parent':k.startsWith('actor')?'actor':'process',v];
 if(/(?:filepath|filename|sha256|signer|codesignaturetrusted)$/.test(k))return [k,v.replace(uuid,'<uuid>')];
 if(/^(?:reqpath|urlpath|uri|urloriginal|requesturi)$/.test(k)){
   const path=v.split(/[?#]/)[0].replace(uuid,'<uuid>');
   return ['path',path];
 }
 if(/^(?:eventname|eventtype|eventcategory|eventaction|eventcode|eventoutcome|action|outcome|qid|application|verdict|threatname|networkprotocol|httprequestmethod|user(name)?|dnsquestionname|urldomain|reqhost|akamaisiemruleactions|sophoscentraleventtype)$/.test(k))
   return [k,v.toLowerCase()];
 if(/^(?:destinationport|dstport|actionremoteport|remoteport)$/.test(k))return ['service',v];
 if(/^(?:destinationip|dstip|actionremoteip|remoteip)$/.test(k))return ['destination',v.toLowerCase()];
 if(/^(?:httpresponsestatuscode|statuscode)$/.test(k))return ['httpStatus',v];
}

export function dimensions(entries){
 const values=new Map();
 for(const pair of entries){
   if(!pair)continue;
   const [k,v]=pair;
   if(!values.has(k))values.set(k,new Set());
   values.get(k).add(v);
 }
 return Object.fromEntries([...values].sort(([a],[b])=>a.localeCompare(b)).map(([k,set])=>[k,fingerprint([...set].sort())]));
}

// Use order only when clocks resolve each step. API row ordering is not evidence.
export function eventOrder(records){
 const steps=[];
 for(const doc of records){
   const row=doc?._source??doc;
   const raw=row._time??row['@timestamp']??row.starttime??row['Start Time'];
   const t=Number(raw)||Date.parse(raw);
   const action=row.event_type??row.event_name??row['Event Name']??row.event?.action??row['event.action']??row.action;
   const outcome=row.event?.outcome??row['event.outcome']??row.outcome;
   const name=outcome?[action,outcome].join('/'):action;
   if(!Number.isFinite(t)||!name)return;
   steps.push([t,String(name).trim().toLowerCase()]);
 }
 steps.sort(([a],[b])=>a-b);
 const sequence=[];
 for(const [n,[time,name]] of steps.entries()){
   if(n&&steps[n-1][0]===time&&steps[n-1][1]!==name)return;
   if(sequence.at(-1)!==name)sequence.push(name);
 }
 if(sequence.length>1)return ['order',JSON.stringify(sequence)];
}

// A field can distinguish siblings only when at least two concrete values exist.
// Missing evidence never votes for a new behavior or the majority.
export function markVariants(items,key){
 const families=new Map();
 for(const item of items){
   const v=item.verification;
   if(!v)continue;
   for(const k of ['chainId','outlier','rareFields','differences','comparisonGap','chainSize'])delete v[k];
   if(v.requiredGap){v.comparisonGap=v.requiredGap;continue}
   if(!v.linked)continue;
   const family=key(item);
   if(!families.has(family))families.set(family,[]);
   families.get(family).push(v);
 }
 for(const [family,rows] of families){
   const values=new Map();
   for(const v of rows)for(const [field,value] of Object.entries(v.parts??{})){
     if(!values.has(field))values.set(field,new Set());
     values.get(field).add(value);
   }
   const differing=[...values].filter(([,set])=>set.size>1).map(([field])=>field).sort();
   const chains=new Map();
   let compared=0;
   for(const v of rows){
     const fields=v.parts??{};
     const absent=fields.childPresence===fingerprint(['absent']);
     const missing=[...values.keys()].filter(k=>fields[k]==null&&!(absent&&k.startsWith('child.'))&&
       (values.get(k).size>1||['command','process','parent','actor','eventname','eventaction','childPresence','source','logonType','host','request','eventoutcome'].includes(k)));
     if(!Object.keys(fields).length||missing.length){
       v.comparisonGap=missing.length?missing:['behavior'];
       continue;
     }
     const id=fingerprint([family,differing.map(k=>[k,fields[k]])]);
     if(!chains.has(id))chains.set(id,[]);
     chains.get(id).push(v);
     compared++;
   }
   const counts=new Map();
   for(const k of differing){
     const freq=new Map();
     for(const group of chains.values())for(const v of group){
       const value=v.parts[k];
       freq.set(value,(freq.get(value)??0)+1);
     }
     const peak=Math.max(...freq.values());
     counts.set(k,{freq,peak});
   }
   for(const [id,group] of chains)for(const v of group){
     v.chainId=id;
     v.chainSize=group.length;
     if(chains.size>1){
       v.differences=differing;
       const rare=differing.filter(k=>{
         const {freq,peak}=counts.get(k);
         const n=freq.get(v.parts[k]);
         return n<peak&&n*2<compared;
       });
       if(rare.length){
         v.outlier=true;
         v.rareFields=rare;
       }
     }
   }
 }
}

export function chainGroups(items){
 const groups=new Map();
 for(const i of items){
   const v=i.verification;
   if(!v?.chainId)continue;
   if(!groups.has(v.chainId))groups.set(v.chainId,{chainId:v.chainId,differences:v.differences,outlier:v.outlier,ids:[]});
   groups.get(v.chainId).ids.push(i.issueId??i.id);
 }
 return [...groups.values()];
}

export function compactCheck(v){
 if(!v)return;
 const {parts,rareEvents,...result}=v;
 if(rareEvents){result.rareEventCount=rareEvents.length;result.rareEvents=rareEvents.slice(0,5)}
 return result;
}
