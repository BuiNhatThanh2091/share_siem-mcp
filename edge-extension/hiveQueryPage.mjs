export async function hiveQueryPage({scope, recordId, search, status, tag, customerTag, offset=0, limit=20}) {
  if(location.origin!=='https://sirpmain.your-domain.example.com')return {error:'THEHIVE_TAB_CHANGED'};
  const root=document.querySelector('[ng-app]')||document.documentElement;
  const injector=window.angular?.element(root).injector()||window.angular?.element(document.body).injector();
  if(!injector)return {error:'ANGULAR_INJECTOR_UNAVAILABLE'};
  const http=injector.get('$http');
  const config={timeout:18000};
  const pick=(obj,keys)=>Object.fromEntries(keys.filter(key=>obj[key]!=null).map(key=>[key,obj[key]]));
  const fields=['_id','sourceRef','title','date','createdAt','severity','source','type','status','case','tags'];
  const rawCustomerTag=customerTag?String(customerTag).trim():'';
  const customerValue=/^kh=/i.test(rawCustomerTag)?rawCustomerTag.slice(3).trim():rawCustomerTag;
  const queryCustomerTag=customerValue?'kH='+customerValue:null;
  const lowerCustomerTag=queryCustomerTag?queryCustomerTag.toLowerCase():null;
  try{
    if(!['alerts_search','tasks','dashboards'].includes(scope)&&!/^[-\w]+$/.test(recordId||''))return {error:'RECORD_ID_REQUIRED'};
    if(scope==='alert_detail'||scope==='task_detail'){
      const path=scope==='alert_detail'?'/api/alert/':'/api/case/task/';
      const {data}=await http.get(path+recordId,config);
      if((data._id??data.id)!==recordId)return {error:'THEHIVE_ID_MISMATCH'};
      return {scope,record:pick(data,[...fields,'description','owner','group','_parent','updatedAt','endDate']),
        observableCount:data.artifacts?.length};
    }
    const lists={
      alerts_search:['alert',fields,'-date'],
      case_alerts:['alert',fields,'-date'],
      dashboards:['dashboard',['_id','title','name','updatedAt','createdAt'],'-createdAt'],
      tasks:['case/task',['_id','_parent','title','status','owner','group','updatedAt'],'-createdAt'],
      task_logs:['case/task/log',['_id','_parent','createdAt','createdBy','message','startDate'],'-createdAt']
    };
    if(!Object.hasOwn(lists,scope))return {error:'THEHIVE_SCOPE_REQUIRED'};
    const [entity,columns,sort]=lists[scope];
    const clauses=[];
    if(search)clauses.push({_string:search});
    if(status)clauses.push({status});
    if(tag)clauses.push({tags:tag});
    else if(queryCustomerTag&&scope==='alerts_search')clauses.push({tags:queryCustomerTag});
    if(scope==='tasks'&&recordId)clauses.push({_parent:{_type:'case',_query:{_id:recordId}}});
    if(scope==='task_logs')clauses.push({_parent:{_type:'case_task',_query:{_id:recordId}}});
    const query=scope==='case_alerts'?{case:recordId}:clauses.length?{_and:clauses}:{};
    const params={range:offset+'-'+(offset+limit),sort};
    const response=await http.post('/api/'+entity+'/_search',{query},{...config,params});
    if(!Array.isArray(response.data))return {error:'THEHIVE_UNEXPECTED_RESPONSE'};
    if(recordId&&['tasks','task_logs'].includes(scope)&&response.data.some(row=>row._parent!==recordId))return {error:'TASK_PARENT_MISMATCH'};
    if(scope==='case_alerts'&&response.data.some(row=>row.case!==recordId))return {error:'ALERT_CASE_MISMATCH'};
    const rawCount=response.data.length;
    const filtered=lowerCustomerTag&&scope==='alerts_search'
      ? response.data.filter(row=>Array.isArray(row.tags)&&row.tags.some(t=>String(t).trim().toLowerCase()===lowerCustomerTag))
      : response.data;
    const rows=filtered.map(row=>pick(row,columns));
    const count=response.headers('x-total');
    const total=/^\d+$/.test(count)?Number(count):null;
    return {scope,offset,total,rows,nextOffset:rawCount&&(total===null?rawCount===limit:offset+rawCount<total)?offset+rawCount:null};
  }catch(error){return {error:error.status>0?'THEHIVE_HTTP_'+error.status:'THEHIVE_QUERY_FAILED'};}
}
