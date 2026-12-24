export async function hiveMutation({expected,kind,value,task}){
 if(location.origin!=='https://sirpmain.your-domain.example.com'||location.pathname!=='/index.html')return {error:'THEHIVE_TAB_CHANGED'};
 const root=document.querySelector('[ng-app]')||document.documentElement;
 const injector=window.angular?.element(root).injector()||window.angular?.element(document.body).injector();
 if(!injector)return {error:'ANGULAR_INJECTOR_UNAVAILABLE'};
 const http=injector.get('$http'), options={timeout:7000}, writeOptions={timeout:25000};
 const path='/api/case/'+encodeURIComponent(expected.routeId);
 const isBulkAlertOp=kind==='merge_alerts'||kind==='preview_alerts';
 const runPool=async(items,limit,fn)=>{
   const size=Math.max(1,Math.min(limit,items.length||1));
   let cursor=0;
   const workers=Array.from({length:size},async()=>{
     while(cursor<items.length){
       const index=cursor++;
       await fn(items[index],index);
     }
   });
   await Promise.all(workers);
 };
 const httpErr=e=>e?.status>0?'THEHIVE_HTTP_'+e.status:'THEHIVE_WRITE_UNCERTAIN';
 try{
   const {data:c}=await http.get(path,options);
   const allowedStatus=isBulkAlertOp&&value?.allowClosed?['Open','Resolved']:['Open'];
   const identityMismatch=c._id!==expected.routeId||String(c.caseId)!==String(expected.caseId)||c.owner!==expected.owner||
     !allowedStatus.includes(c.status)||c.title!==expected.title||Number(c.severity)!==expected.severity;
   // TheHive appends "Merged with alert" to description and adds tags during merge, so only strict-check them on non-merge writes.
   const contentMismatch=!isBulkAlertOp&&((c.description||'')!==expected.description||JSON.stringify(c.tags||[])!==JSON.stringify(expected.tags));
   if(identityMismatch||contentMismatch)return {error:'CASE_CHANGED'};
   if(isBulkAlertOp){
     if((c.tags||[]).some(t=>String(t).trim().toLowerCase()==='noibo'))return {error:'NOIBO_USE_EXISTING_WORKFLOW'};
     const targetCustomer=String(expected.customer||'').trim().toLowerCase();
     if(!targetCustomer)return {error:'CUSTOMER_MISMATCH'};
     const ids=[...new Set((value?.alertIds||[]).map(x=>String(x).trim()).filter(Boolean))];
     if(!ids.length)return {error:'INVALID_OPERATION'};
     const classifyAlert=(alertId,a)=>{
       if(!a||a._id!==alertId)return {skip:{alertId,reason:'ALERT_IDENTITY_MISMATCH'}};
       const tags=Array.isArray(a.tags)?a.tags.map(String):[];
       const ownerTag=tags.find(t=>/^owner=/i.test(t))??null;
       if(tags.some(t=>t.trim().toLowerCase()==='noibo'))return {skip:{alertId,reason:'ALERT_HAS_NOIBO_TAG'}};
       const kh=tags.find(t=>/^kh=/i.test(t))?.replace(/^kh=/i,'').trim().toLowerCase();
       if(!kh)return {skip:{alertId,reason:'MISSING_CUSTOMER_TAG'}};
       if(kh!==targetCustomer)return {skip:{alertId,reason:'CUSTOMER_MISMATCH',alertCustomer:kh}};
       if(a.case===c._id)return {skip:{alertId,reason:'ALREADY_IN_TARGET_CASE',status:a.status}};
       if(a.case&&a.case!==c._id)return {skip:{alertId,reason:'ALREADY_LINKED_OTHER_CASE',case:a.case,status:a.status}};
       if(!['New','Updated'].includes(a.status))return {skip:{alertId,reason:'STATUS_'+a.status}};
       return {ready:{alertId,sourceRef:a.sourceRef,severity:a.severity,title:a.title,ownerTag}};
     };
     const readConcurrency=Math.max(1,Math.min(10,Number(value?.readConcurrency)||8));
     if(kind==='preview_alerts'){
       const ready=[],skipped=[];
       await runPool(ids,readConcurrency,async alertId=>{
         try{
           const {data:a}=await http.get('/api/alert/'+encodeURIComponent(alertId),options);
           const res=classifyAlert(alertId,a);
           if(res.skip)skipped.push(res.skip);
           else ready.push(res.ready);
         }catch(e){
           skipped.push({alertId,reason:httpErr(e)});
         }
       });
       return {ok:true,case:{caseId:String(c.caseId),routeId:c._id,customer:targetCustomer,status:c.status,severity:Number(c.severity),title:c.title},ready,skipped};
     }
     const writeConcurrency=Math.max(1,Math.min(8,Number(value?.concurrency)||4));
     const deadline=Date.now()+Math.min(72000,Math.max(15000,Number(value?.timeBudgetMs)||68000));
     const merged=[],skipped=[],failed=[],remaining=[],candidates=[],toReadback=[];
     // Phase 1: parallel GET pre-check so invalid or SOAR-claimed alerts are skipped immediately.
     await runPool(ids,readConcurrency,async alertId=>{
       if(Date.now()>=deadline){remaining.push(alertId);return;}
       try{
         const {data:a}=await http.get('/api/alert/'+encodeURIComponent(alertId),options);
         const res=classifyAlert(alertId,a);
         if(res.skip)skipped.push(res.skip);
         else candidates.push(alertId);
       }catch(e){
         failed.push({alertId,reason:httpErr(e)});
       }
     });
     // Phase 2: parallel bounded POST /merge to claim alerts ahead of SOAR without hitting the worker hard timeout.
     const postMerge=async alertId=>{
       const alertUrl='/api/alert/'+encodeURIComponent(alertId);
       for(let attempt=0;attempt<2;attempt++){
         try{
           await http.post(alertUrl+'/merge/'+encodeURIComponent(c._id),{},{timeout:15000});
           toReadback.push({alertId});
           return;
         }catch(e){
           const status=Number(e?.status||0);
           let check=await http.get(alertUrl,{timeout:10000}).then(r=>r?.data,()=>null);
           if(!check?.case&&status===0&&Date.now()<deadline-4000){
             await new Promise(resolve=>setTimeout(resolve,1200));
             check=await http.get(alertUrl,{timeout:10000}).then(r=>r?.data,()=>null);
           }
           if(check?.case===c._id){
             merged.push({alertId,status:check.status||null,case:check.case,...(check.status!=='Imported'?{statusPending:true}:{}),recoveredFrom:status>0?'HTTP_'+status:'POST_UNCERTAIN'});
             return;
           }
           if(check?.case&&check.case!==c._id){
             skipped.push({alertId,reason:'ALREADY_LINKED_OTHER_CASE',case:check.case,status:check.status||null});
             return;
           }
           const retryable=status===0||status===409||status===429||status>=500;
           if(attempt===0&&retryable&&Date.now()<deadline-8000){
             await new Promise(resolve=>setTimeout(resolve,250));
             continue;
           }
           failed.push({alertId,reason:httpErr(e),status:check?.status||null,case:check?.case||null,err:String(e?.data?.message||e?.message||'').slice(0,120)||undefined});
           return;
         }
       }
     };
     await runPool(candidates,writeConcurrency,async alertId=>{
       if(Date.now()>=deadline){remaining.push(alertId);return;}
       await postMerge(alertId);
     });
     // Phase 3: parallel readback; treat case===routeId as merged even if status sync lags behind Imported.
     await runPool(toReadback,readConcurrency,async({alertId})=>{
       try{
         const {data:after}=await http.get('/api/alert/'+encodeURIComponent(alertId),{timeout:10000});
         if(after?.case===c._id){
           merged.push({alertId,status:after.status||null,case:after.case,...(after.status!=='Imported'?{statusPending:true}:{})});
         }else if(after?.case&&after.case!==c._id){
           skipped.push({alertId,reason:'ALREADY_LINKED_OTHER_CASE',case:after.case,status:after.status||null});
         }else{
           failed.push({alertId,reason:'MERGE_READBACK_MISMATCH',status:after?.status||null,case:after?.case||null});
         }
       }catch(e){
         failed.push({alertId,reason:httpErr(e)});
       }
     });
     // Phase 3b: final end-of-wave readback sweep for delayed THEHIVE_WRITE_UNCERTAIN commits.
     const uncertain=failed.filter(item=>item?.reason==='THEHIVE_WRITE_UNCERTAIN'&&!item?.case);
     if(uncertain.length&&Date.now()<deadline-3500){
       const waitMs=Math.min(2500,Math.max(500,Number(value?.finalReadbackDelayMs)||2500));
       await new Promise(resolve=>setTimeout(resolve,waitMs));
       const resolved=new Set();
       await runPool(uncertain,readConcurrency,async item=>{
         try{
           const {data:after}=await http.get('/api/alert/'+encodeURIComponent(item.alertId),{timeout:10000});
           if(after?.case===c._id){
             merged.push({alertId:item.alertId,status:after.status||null,case:after.case,...(after.status!=='Imported'?{statusPending:true}:{}),recoveredFrom:'END_OF_WAVE_READBACK'});
             resolved.add(item.alertId);
           }else if(after?.case&&after.case!==c._id){
             skipped.push({alertId:item.alertId,reason:'ALREADY_LINKED_OTHER_CASE',case:after.case,status:after.status||null});
             resolved.add(item.alertId);
           }
         }catch{/* leave in failed */}
       });
       if(resolved.size){
         const kept=failed.filter(item=>!resolved.has(item.alertId));
         failed.length=0;
         failed.push(...kept);
       }
     }
     let descriptionCleared,descriptionClearError;
     if(value?.clearDescription===true&&c.status==='Open'&&(merged.length>0||value?.forceClearDescription===true)){
       try{
         await http.patch(path,{description:''},{timeout:10000});
         const {data:afterCase}=await http.get(path,{timeout:10000});
         descriptionCleared=(afterCase?.description||'')==='';
       }catch(e){
         descriptionCleared=false;
         descriptionClearError=httpErr(e);
       }
     }
     return {ok:true,caseId:String(c.caseId),routeId:c._id,severity:Number(c.severity),merged,skipped,failed,remaining,
       ...(descriptionCleared!==undefined?{descriptionCleared}:{}),
       ...(descriptionClearError?{descriptionClearError}:{})};
   }
   if(kind==='task'){
     const url='/api/case/task/'+encodeURIComponent(task.id);
     const {data:t}=await http.get(url,options);
     if(t._parent!==c._id||t._id!==task.id||t.status!==task.status||t.title!==task.title||
       !((t.status==='Waiting'&&value==='InProgress')||(t.status==='InProgress'&&value==='Completed')))
       return {error:'TASK_CHANGED'};
     await http.patch(url,{status:value},writeOptions);
     if((await http.get(url,options)).data.status!==value)return {error:'TASK_READBACK_FAILED'};
   }else if(kind==='description'&&typeof value==='string'&&value.trim()){
     await http.patch(path,{description:value},writeOptions);
   }else if(kind==='resolve'&&['TruePositive','FalsePositive','Indeterminate'].includes(value.resolutionStatus)&&value.summary){
     try{
       await http.patch(path,{status:'Resolved',resolutionStatus:value.resolutionStatus,summary:value.summary,
         severity:Math.min(2,expected.severity),endDate:Date.now()},writeOptions);
     }catch(e){
       if(Number(e?.status)>0)return {error:httpErr(e)};
       const after=await http.get(path,{timeout:10000}).then(r=>r?.data,()=>null);
       if(after?.status==='Resolved'&&after?.resolutionStatus===value.resolutionStatus&&after?.summary===value.summary){
         return {ok:true};
       }
       throw e;
     }
   }else return {error:'INVALID_OPERATION'};
   return {ok:true};
 }catch(e){return {error:httpErr(e)};}
}
