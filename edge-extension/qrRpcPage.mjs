export async function qrRpcPage({method,id,times,limit,origin}) {
 if(location.origin!==origin)return {error:'ORIGIN_CHANGED'};
 const [app,action]=method.split('.');
 const args=id?JSON.stringify({offenseId:String(id),startTime:times[0],endTime:times[1],numberOfEvents:String(limit)}):null;
 const json=await new Promise(resolve=>{
 const timer=setTimeout(()=>resolve(null),20000);
 function finish(x){clearTimeout(timer);resolve(x)}
 window.applicationMethod(app,action,args,id?'EventList':null,finish,()=>finish(null),()=>finish(null));
 });
 if(!json)return {error:'QR_RPC_EMPTY'};
 const result=json.result??json;
 const html=result.HTML??result;
 if(typeof html!=='string')return {error:'QR_RPC_FORMAT_'+Object.keys(result).slice(0,5).join('_')};
 const doc=new DOMParser().parseFromString(html,'text/html');
 if(!id){
 const map=new Map();
 for(const a of doc.querySelectorAll('a[href*="OffenseSummary"]')){
 const key=a.getAttribute('href').match(/summaryId=(\d+)/)?.[1];
 if(key&&a.textContent.trim())map.set(key,{id:key,title:a.textContent.trim(),row:a.closest('tr')?.textContent?.replace(/\s+/g,' ').trim().slice(0,400)});
 }
 return {offenses:[...map.values()]};
 }
 const grid=doc.querySelector('#events_table');
 if(!grid)return {error:'QR_NO_EVENTS_TABLE'};
 const [header,...rows]=Array.from(grid.rows);
 const names=Array.from(header.cells,c=>c.textContent.trim());
 return {events:rows.filter(r=>r.cells.length===names.length).slice(0,limit).map(row=>Object.fromEntries(Array.from(row.cells,(c,i)=>[names[i],c.title||c.querySelector('[title]')?.title||c.textContent.trim()])))};
}
