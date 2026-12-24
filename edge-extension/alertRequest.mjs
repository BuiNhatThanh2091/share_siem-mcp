// Only inspect positive filter clauses. Never substitute the index query for an Alerts view.
export function alertRequest(body,range){
 const entries=body.batch??[body];
 for(const entry of entries){
   const req=entry.request??entry;
   if(!req?.pagination||!req.ruleTypeIds?.some(id=>id.startsWith('siem.')))continue;
   const query=req.params?.query??req.query??req.params?.body?.query;
   if(!query)continue;
   const bounds=[];
   function collect(node){
     if(Array.isArray(node))return node.forEach(collect);
     if(!node||typeof node!=='object')return;
     const time=node.range?.['@timestamp'];
     if(time&&Date.parse(time.gte)<Date.parse(time.lte??time.lt))bounds.push({from:time.gte,to:time.lte??time.lt});
     if(node.bool){collect(node.bool.filter);collect(node.bool.must);}
   }
   collect(query);
   const match=range.inheritTime?bounds.at(-1):bounds.find(b=>Date.parse(b.from)===Date.parse(range.from)&&Date.parse(b.to)===Date.parse(range.to));
   if(match)return {query,runtime:req.runtimeMappings,...match};
 }
}
