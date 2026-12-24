import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const {inspect,markVariants}=await import(pathToFileURL(resolve(process.argv[2]||'.','src/verification.mjs')));
export function trial(field,value,n,positions){
 const rows=Array.from({length:n},(_,id)=>{
  const event={'event.action':'login','event.outcome':'failure','source.ip':'192.0.2.1',LogonType:3,'url.original':'/a?q=x','host.name':'fixture','process.name':'main'};
  if(positions.includes(id))event[field]=value;
  return {id,verification:inspect(id,[event],'fixture')};
 });
 markVariants(rows,()=> 'fixture');
 return rows.filter(x=>x.verification.outlier).map(x=>x.id);
}
const start=performance.now(),results=[];
for(const [field,value] of Object.entries({'source.ip':'192.0.2.2',LogonType:10,'url.original':'/a?q=y','host.name':'new','process.name':'child','event.outcome':'success'})){
 for(const ids of [[],[0],[49,50],[99],[998,999]]){
 const found=trial(field,value,ids.at(-1)>100?1000:100,ids);
 results.push({field,ids,found});
 }}
const digest=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
console.log(JSON.stringify({oracle:digest(results.map(({field,ids})=>[field,ids])),result:digest(results),ms:performance.now()-start,
cases:results.length,expected:results.flatMap(x=>x.ids).length,tp:results.reduce((n,x)=>n+x.found.filter(i=>x.ids.includes(i)).length,0),
fp:results.reduce((n,x)=>n+x.found.filter(i=>!x.ids.includes(i)).length,0),
missed:[...new Set(results.filter(x=>x.ids.some(i=>!x.found.includes(i))).map(x=>x.field))]}));
