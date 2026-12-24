export async function qrArielPage({origin,query,limit,page}) {
 if(location.origin!==origin)return {error:'QR_ORIGIN_CHANGED'};
 const path='/console/do/ariel/arielSearch';
 const form={appName:'EventViewer',pageId:'EventList',dispatch:'performSearch',"values['searchMode']":'AQL',searchOrigin:'SEARCH_RESULTS_AQL',"values['timeRangeType']":'aqlTime',"values['interval']":'300000',"values['searchName']":'',"values['searchId']":'null',"values['aql']":query,"values['aqlLines']":JSON.stringify(query.split('\n')),"values['recordsLimit']":''};
 const request=async(url,opts={})=>{
 const r=await fetch(url,{mode:'same-origin',redirect:'error',signal:AbortSignal.timeout(30000),...opts});
 if(!r.ok)throw Error('ARIEL_HTTP_'+r.status);
 return r.text();
 };
 const html=await request(path+'?'+new URLSearchParams(form));
 const handle=html.match(/handleId=([a-f0-9-]+-ASYNCHRONOUS)/i)?.[1];
 const postPage=async n=>request(path+'?ds='+Date.now(),{method:'POST',body:new URLSearchParams({...form,handleId:handle,pageNumber:String(n),pageSize:'100',noBTrail:'true',queryId:handle,"values['orderBy']":'',"values['sorting']":'desc',ajax:'true',timeseries:'false',useCursor:'true',paging:'true'})});
 if(!handle)return {error:'AQL_NOT_ACCEPTED'};
 for(let i=0;i<50;i++){
 if(i)await new Promise(r=>setTimeout(r,1000));
 const raw=await postPage(page);
 if(!raw.includes('handleId:"'+handle+'"'))return {error:'AQL_HANDLE_MISMATCH'};
 const status=raw.match(/\bstatus:\s*"([A-Z_]+)"/)?.[1];
 if(['CANCELED','CANCELLED','ERROR','FAILED'].includes(status))return {error:'AQL_FAILED'};
 if(status!=='COMPLETED')continue;
 const total=Number(raw.match(/\btotal_records:\s*(\d+)/)?.[1]);
 if(!Number.isSafeInteger(total))return {error:'AQL_RECORD_COUNT_UNKNOWN'};
  const pages=Number(raw.match(/\btotalPages:\s*(\d+)/)?.[1]);
 if(page>1&&(!pages||page>pages))return {error:'AQL_PAGE_OUT_OF_RANGE'};
 const rows=[];
 if(total){
 const field=raw.match(/\btable_data:\s*("(?:[^"\\]|\\.)*")/s)?.[1];
 if(!field)return {error:'AQL_TABLE_MISSING'};
 const doc=new DOMParser().parseFromString(JSON.parse(field),'text/html');
 doc.querySelectorAll('script,style').forEach(n=>n.remove());
 for(const row of doc.querySelectorAll('#defaultTable > tbody > tr')){
 const cols=[...row.cells].filter(c=>c.hasAttribute('propertyindex'));
 if(!cols.length)continue;
 const item={};
 for(const c of cols){
 const label=c.getAttribute('propertylabel')||c.getAttribute('propertyname')||'column';
 const key=Object.hasOwn(item,label)?label+'_'+c.getAttribute('propertyindex'):label;
 item[key]=c.querySelector('span[title]')?.title||c.textContent.trim();
 }
 rows.push(item);
 if(rows.length>=limit)break;
 }
 if(!rows.length)return {error:'AQL_ROWS_UNAVAILABLE'};
 }
 return {source:'QRadar Ariel internal endpoint',status,total,page,pages,rows,truncated:total>rows.length};
 }
 return {error:'AQL_TIMEOUT'};
}
