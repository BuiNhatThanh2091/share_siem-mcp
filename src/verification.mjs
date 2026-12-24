import {dimension,dimensions,eventOrder} from './behavior-chains.mjs';
export {markVariants} from './behavior-chains.mjs';
import {hash} from './journal.mjs';

// Compare observations, never alert descriptions, severity or rule names.
const signals=[
 ['ENCODED_EXECUTION',/\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]*\s-(?:enc|encodedcommand)\s+\S+/i],
 ['DOWNLOAD_EXECUTION',/\b(?:curl|wget)\b[^\r\n]*\|\s*(?:ba)?sh\b|downloadstring\s*\(|invoke-expression\b/i],
 ['CREDENTIAL_ACCESS',/mimikatz|sekurlsa::|lsass(?:\.exe)?\b.*\b(?:dump|comsvcs)\b/i],
 ['EXPLOIT_REQUEST',/\$\{jndi:|(?:\.\.\/){2,}etc\/passwd|\/bin\/(?:ba)?sh\s+-c\b/i],
 ['MALICIOUS_DETECTION',/\b(?:ransomware|reverse shell|command and control|confirmed malware|credential dumping)\b/i]
];
const relevant=/logon.?type|host.?name|computer.?name|command|cmd|process|file|sha256|signer|action|outcome|destination|remote_ip|remote_port|domain|url|uri|reqpath|statuscode|status_code|event.?name|source.?ip|src.?ip|cliip|port|application|category|event.?action|event.?code|event.?type|request|response|network|event_type|payload|verdict|threat|malware|dns|username|user\.name|qid/i;
const identity=/(?:^|[._])(?:id|entity_id|guid|pid|timestamp|time|uuid|causality_id)$/i;
function fields(obj,visit,prefix=''){
 if(!obj||typeof obj!=='object')return;
 for(const [key,v] of Object.entries(obj)){
  const path=prefix?prefix+'.'+key:key;
  if(v&&typeof v==='object')fields(v,visit,path);
  else if(v!=null&&String(v).trim())visit(path,String(v));
 }
}
export function inspect(id,records,scope,partial=false,children,required=[]){
 const risks=new Set(),features=new Set(),pairs=[],counts=new Map(),eventParts=records.map(()=>[]);
 const missing=new Set();
 for(const [n,doc] of records.entries())fields(doc?._source??doc,(key,value)=>{
   if(required.includes(key)){
     const p=['required.'+key,identity.test(key)?'present':value];pairs.push(p);eventParts[n].push(p);if(!identity.test(key))features.add(key);
   }
   if(identity.test(key)||!relevant.test(key))return;
   if(/command|cmd|payload|url|uri|reqpath|event.?name|threat|malware|verdict|process.*name/i.test(key)){
     let decoded=value;
     try{decoded=decodeURIComponent(value)}catch{}
     if(/verdict/i.test(key)&&/^malicious$/i.test(decoded))risks.add('MALICIOUS_DETECTION');
     for(const [name,re] of signals)if(re.test(decoded))risks.add(name);
   }
   const pair=dimension(key,value);
   if(pair)eventParts[n].push(pair);
   if(pair)pairs.push(children&&n>0?['child.'+pair[0],pair[1]]:pair);
   features.add(key);
 });
 for(const [n,fields] of eventParts.entries()){
   for(const key of required)if(!fields.some(([k])=>k==='required.'+key))missing.add(key);
   for(const [k,v] of fields){
     const token=JSON.stringify([k,v]);
     if(!counts.has(token))counts.set(token,{k,indices:[]});
     counts.get(token).indices.push(n);
   }
 }
 const peak=new Map();
 for(const {k,indices} of counts.values())peak.set(k,Math.max(peak.get(k)??0,indices.length));
 const rareEvents=new Map();
 for(const {k,indices} of counts.values())if(indices.length<peak.get(k)&&indices.length*2<records.length){
   for(const index of indices){
     if(!rareEvents.has(index))rareEvents.set(index,{index,eventId:hash([scope,id,records[index]]),fields:[]});
     rareEvents.get(index).fields.push(k);
   }
 }
 if(!children&&!partial&&records.length>1)pairs.push(eventOrder(records));
 if(required.length){
   pairs.push(['frequency',String(records.length)]);
   const times=records.map(doc=>doc?._source??doc).map(r=>r._time??r['@timestamp']??r.starttime??r['Start Time']).map(x=>Number(x)||Date.parse(x));
   if(records.length>1&&times.every(Number.isFinite))pairs.push(['durationMs',String(Math.max(...times)-Math.min(...times))]);
 }
 if(children&&!children.partial)pairs.push(['childPresence',children.total?'present':'absent']);
 if(risks.size)pairs.push(['danger',[...risks].sort().join(',')]);
 else pairs.push(['danger','none']);
 const parts=dimensions(pairs);
 if(Object.keys(parts).length===1&&!risks.size)delete parts.danger;
 const linked=records.length>0&&features.size>0;
 return {linked,partial,requiredGap:missing.size?[...missing]:undefined,rareEvents:rareEvents.size?[...rareEvents.values()]:undefined,signals:[...risks],parts,profile:linked?hash(parts).slice(0,16):undefined,
   ref:linked?hash([scope,id,records,partial]).slice(0,20):undefined};
}

// Bind the analyst's statement to an observed value, not just a copied reference.
export function validateFinding(f,v,id,records=[],deepRecords=[]){
 const fail=code=>{throw Error(code+' '+id)};
 if(f.verdict==='Indeterminate'){
   if(!f.gap?.trim())fail('GAP_REQUIRED');
   return;
 }
 if(!v?.linked||!v.ref||f.evidenceRef!==v.ref)fail('ID_EVIDENCE_REQUIRED');
 for(const k of ['behavior','evidence','protection','impact','priority','outcome'])
   if(!f[k]?.trim())fail('MISSING_'+k.toUpperCase());
 function contains(docs,fragment){
 let seen=false;
 const observed=fragment?.trim();
 if(observed)for(const doc of docs)fields(doc?._source??doc,(key,value)=>{
   if(!identity.test(key)&&relevant.test(key)&&
      (value===observed||(observed.length>=8&&value.includes(observed))))seen=true;
 });
 return seen;
 }
 if(!contains(records,f.observed))fail('OBSERVATION_NOT_FOUND');
 if((v.rareEvents||v.outlier||v.comparisonGap||v.signals.length||v.partial)&&!f.justification?.trim())fail('INDIVIDUAL_REASON_REQUIRED');
 if(v.signals.length && v.deep!=='complete')fail('DANGER_TRACE_INCOMPLETE');
 if(v.signals.length&&!contains(deepRecords,f.deepObserved))fail('DEEP_OBSERVATION_REQUIRED');
 if(f.verdict==='FP' && (v.partial||v.comparisonGap||v.signals.length) && !f.benignEvidence?.trim())fail('POSITIVE_BENIGN_EVIDENCE_REQUIRED');
}

export function requireReview(row){
 if(row.state==='reused' && (!row.report?.evidenceRef||row.report.evidenceRef!==row.verification?.ref||
   row.verification?.rareEvents||row.verification?.outlier||row.verification?.comparisonGap||row.verification?.signals.length||row.verification?.partial)){
   delete row.report;
   row.state='review';
 }
}
export function coverage(items){
 const count=fn=>items.filter(i=>fn(i.verification)).length;
 return {linked:count(v=>v?.linked),outliers:count(v=>v?.outlier),danger:count(v=>v?.signals?.length),
   deepComplete:count(v=>v?.deep==='complete'),deepOpen:count(v=>v?.signals?.length&&v.deep!=='complete')};
}
