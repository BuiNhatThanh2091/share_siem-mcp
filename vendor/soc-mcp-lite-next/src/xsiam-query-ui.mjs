import { createHash } from 'node:crypto';

export const normalizeQueryText=value=>String(value||'').replace(/\r\n?/g,'\n').trim();
export const hashQueryText=value=>createHash('sha256').update(normalizeQueryText(value),'utf8').digest('hex');

export async function restoreXsiamWindow(page) {
  const session=await page.context().newCDPSession(page);
  try{
    const {bounds}=await session.send('Browser.getWindowForTarget');
    // Keep managed Edge in the background; never un-minimize or steal OS focus.
    return {previousWindowState:bounds.windowState,restored:false,visibility:await page.evaluate(()=>document.visibilityState)};
  }finally{await session.detach();}
}

export async function ensureXsiamForegroundSemantics(page) {
  return page.evaluate(()=>{
    if(window.__socLiteXsiamBgPatched){
      if(document.hidden||document.visibilityState==='hidden'){
        try{
          Object.defineProperty(document,'hidden',{configurable:true,get:()=>false});
          Object.defineProperty(document,'visibilityState',{configurable:true,get:()=>'visible'});
        }catch{}
        document.dispatchEvent(new Event('visibilitychange'));
        window.dispatchEvent(new Event('focus'));
      }
      return {patched:true,alreadyPatched:true,visibilityState:document.visibilityState};
    }
    const nativeHiddenDesc=Object.getOwnPropertyDescriptor(Document.prototype,'hidden')||Object.getOwnPropertyDescriptor(document,'hidden');
    const nativeVisDesc=Object.getOwnPropertyDescriptor(Document.prototype,'visibilityState')||Object.getOwnPropertyDescriptor(document,'visibilityState');
    const isReallyHidden=()=>{
      try{
        if(nativeVisDesc?.get)return nativeVisDesc.get.call(document)==='hidden';
        if(nativeHiddenDesc?.get)return Boolean(nativeHiddenDesc.get.call(document));
      }catch{}
      return false;
    };
    const wasHidden=isReallyHidden();
    try{
      Object.defineProperty(document,'hidden',{configurable:true,get:()=>false});
      Object.defineProperty(document,'visibilityState',{configurable:true,get:()=>'visible'});
    }catch{}
    const nativeRaf=window.requestAnimationFrame?.bind(window);
    const nativeCancelRaf=window.cancelAnimationFrame?.bind(window);
    if(nativeRaf){
      const fallbackTimers=new Map();
      let nextSyntheticId=1_000_000_000;
      window.requestAnimationFrame=callback=>{
        if(!isReallyHidden())return nativeRaf(callback);
        const id=++nextSyntheticId;
        let settled=false;
        let nativeId=0;
        const finish=ts=>{
          if(settled)return;
          settled=true;
          const entry=fallbackTimers.get(id);
          if(entry){clearTimeout(entry.timer);fallbackTimers.delete(id);}
          if(nativeId&&nativeCancelRaf)nativeCancelRaf(nativeId);
          callback(ts);
        };
        const timer=setTimeout(()=>finish(performance.now()),32);
        fallbackTimers.set(id,{timer,get nativeId(){return nativeId;}});
        nativeId=nativeRaf(ts=>finish(ts));
        return id;
      };
      window.cancelAnimationFrame=id=>{
        const entry=fallbackTimers.get(id);
        if(entry){
          clearTimeout(entry.timer);
          if(entry.nativeId&&nativeCancelRaf)nativeCancelRaf(entry.nativeId);
          fallbackTimers.delete(id);
          return;
        }
        if(nativeCancelRaf)nativeCancelRaf(id);
      };
    }
    window.__socLiteXsiamBgPatched=true;
    if(wasHidden){
      document.dispatchEvent(new Event('visibilitychange'));
      window.dispatchEvent(new Event('focus'));
    }
    return {patched:true,alreadyPatched:false,wasHidden,visibilityState:document.visibilityState};
  }).catch(()=>({patched:false}));
}

export async function inspectXsiamPageSession(page) {
  return page.evaluate(()=>{
    const visible=el=>Boolean(el&&el.getClientRects().length&&getComputedStyle(el).visibility!=='hidden');
    const dialogs=[...document.querySelectorAll('.modal-dialog,[role="dialog"],[class*="modal" i]')].filter(visible);
    const dialogText=dialogs.map(d=>(d.innerText||'').trim()).filter(Boolean).join('\n');
    const bodyText=(document.body?.innerText||'').trim();
    const sessionModal=/\bAUTO\s*LOGOUT\b|minutes?\s+of\s+inactivity|session\s+(?:has\s+)?expired|please\s+log\s*(?:in|back\s+in)|re-?authenticate/i.test(dialogText);
    const configUpdateRequired=/Configuration\s+update\s+available[\s\S]{0,160}Refresh\s+the\s+page/i.test(bodyText.slice(0,3000));
    const permissionDenied=!sessionModal&&/\b(?:403|access\s+denied|insufficient\s+permissions?|not\s+authorized\s+to\s+view)\b/i.test(dialogText||bodyText.slice(0,1500));
    return {
      sessionExpired:sessionModal,
      configUpdateRequired,
      permissionDenied,
      modalSnippet:dialogText?dialogText.slice(0,300):null
    };
  }).catch(()=>({sessionExpired:false,configUpdateRequired:false,permissionDenied:false,modalSnippet:null}));
}

export async function readXsiamExecutionState(page, { checkRunLoading = true } = {}) {
  return page.evaluate(({ checkRunLoading: includeRunLoading })=>{
    const visible=el=>el.getClientRects().length&&getComputedStyle(el).visibility!=='hidden';
    const text=document.body?.innerText||'';
    const buttons=[...document.querySelectorAll('button,[role="button"]')].filter(visible);
    const labelOf=el=>(el.innerText||el.getAttribute('aria-label')||'').trim();
    const cancelButtons=buttons
      .filter(el=>/^Cancel Query$/i.test(labelOf(el)))
      .map(el=>({text:(el.innerText||'').trim(),ariaLabel:el.getAttribute('aria-label')||null}));
    const cancel=cancelButtons.length>0;
    const runningBanner=/Query is running\s*[-–]?\s*loading results/i.test(text);
    const hasRunButton=buttons.some(el=>/^Run$/i.test(labelOf(el)));
    const loadingButtons=buttons.filter(el=>/^Loading\.{0,3}$/i.test(labelOf(el))).map(el=>labelOf(el));
    const toolbarLoadingLabel=/\bSave as\s+Loading\.{3}/i.test(text);
    const runLoading=!hasRunButton&&(loadingButtons.length>0||toolbarLoadingLabel);
    return {running:cancel||runningBanner||(includeRunLoading&&runLoading),cancel,runningBanner,runLoading,cancelButtons,loadingButtons,text};
  }, { checkRunLoading });
}

export async function inspectMonacoEditor(field,valueToSet) {
  return field.evaluate((el,value)=>{
    const root=el.closest('.monaco-editor');
    const api=window.monaco?.editor;
    const editors=api?.getEditors?.()||[];
    const editor=editors.find(item=>item.getDomNode()===root);
    const models=api?.getModels?.()||[];
    const model=editor?.getModel()||(models.length===1?models[0]:null);
    if(value!==undefined&&model)model.setValue(value);
    return {modelAvailable:Boolean(model),modelValue:model?.getValue(),textareaValue:el.value,
      renderedText:[...(root?.querySelectorAll('.view-line')||[])].map(line=>line.textContent).join('\n'),
      setViaModel:value!==undefined&&Boolean(model)};
  },valueToSet);
}

export function verifiedMonacoText(state,expected) {
  if(state.modelAvailable)return normalizeQueryText(state.modelValue)===normalizeQueryText(expected);
  const visible=value=>String(value||'').replace(/[\s\u200b]/g,'');
  return normalizeQueryText(state.textareaValue)===normalizeQueryText(expected)&&visible(state.renderedText)===visible(expected);
}

// Only observe traffic produced by the UI action. Never issue an API request here.
export async function confirmXsiamSubmission(page,expected,action,{timeoutMs=10000}={}) {
  const candidates=[];
  let matched=null;
  let matchedRequest=null;
  const expectedText=normalizeQueryText(expected);
  const collect=(value,path='')=>{
    if(typeof value==='string'){
      if(/\b(?:dataset\s*=|datamodel\b|config\s+timeframe|search\s+")/i.test(value))candidates.push({path,query:value});
    }else if(value&&typeof value==='object')for(const [key,item] of Object.entries(value))collect(item,path?`${path}.${key}`:key);
  };
  const listener=request=>{
    if(!['xhr','fetch'].includes(request.resourceType()))return;
    if(new URL(request.url()).origin!==new URL(page.url()).origin)return;
    if(/\/xql\//.test(new URL(page.url()).pathname)&&! /\/xql\/start_investigation\/?$/.test(new URL(request.url()).pathname))return;
    if(/validate|autocomplete|suggest|schema/i.test(new URL(request.url()).pathname))return;
    const before=candidates.length;
    try{collect(JSON.parse(request.postData()||'null'));}catch{}
    if(candidates.length===before)for(const [key,value] of new URL(request.url()).searchParams)collect(value,key);
    for(const candidate of candidates.slice(before)){
      candidate.endpoint=new URL(request.url()).pathname;
      if(normalizeQueryText(candidate.query)===expectedText){matched=candidate;matchedRequest=request;}
    }
  };
  page.on('request',listener);
  try{
    await action();
    const deadline=Date.now()+timeoutMs;
    while(!matched&&Date.now()<deadline)await new Promise(resolve=>setTimeout(resolve,100));
    if(!matched)throw Object.assign(Error('READ_QUERY_SUBMISSION_NOT_CONFIRMED'),{diagnostics:{expectedQuery:expected,candidateQueries:candidates.slice(-5)},retryable:false});
    let responseStatus=null;
    let executionId=null;
    if(typeof matchedRequest?.response==='function'){
      const remaining=Math.max(500,Math.min(5000,deadline-Date.now()));
      const resp=await Promise.race([
        matchedRequest.response().catch(()=>null),
        new Promise(resolve=>setTimeout(()=>resolve(null),remaining))
      ]);
      if(resp){
        responseStatus=typeof resp.status==='function'?resp.status():null;
        if(Number.isFinite(responseStatus)&&responseStatus>=400){
          throw Object.assign(Error(`READ_QUERY_SUBMISSION_HTTP_ERROR:${responseStatus}`),{diagnostics:{endpoint:matched.endpoint,responseStatus},retryable:false});
        }
        if(typeof resp.json==='function'){
          const body=await Promise.race([
            resp.json().catch(()=>null),
            new Promise(resolve=>setTimeout(()=>resolve(null),1500))
          ]);
          const id=body?.reply?.execution_id||body?.reply?.query_id||body?.execution_id||body?.query_id||null;
          if(id!=null)executionId=String(id);
        }
      }
    }
    return {confirmed:true,endpoint:matched.endpoint,queryPath:matched.path,responseStatus,...(executionId?{executionId}:{})};
  }finally{page.off('request',listener);}
}

function normalizeZoneToken(rawZone) {
  const z=String(rawZone||'').trim();
  if(!z)throw Error('READ_TIME_RANGE_INVALID: timezone required');
  if(z==='Z'||z.toUpperCase()==='UTC')return 'UTC';
  const utcOffset=z.match(/^UTC([+-])(\d{1,2})(?::?(\d{2}))?$/i);
  if(utcOffset){
    const hh=Number(utcOffset[2]),mm=Number(utcOffset[3]||'00');
    if(hh>14||mm>59||(hh===14&&mm>0))throw Error('READ_TIME_RANGE_INVALID: offset out of range');
    return `${utcOffset[1]}${String(hh).padStart(2,'0')}:${String(mm).padStart(2,'0')}`;
  }
  const numOffset=z.match(/^([+-])(\d{2}):?(\d{2})$/);
  if(numOffset){
    const hh=Number(numOffset[2]),mm=Number(numOffset[3]);
    if(hh>14||mm>59||(hh===14&&mm>0))throw Error('READ_TIME_RANGE_INVALID: offset out of range');
    return `${numOffset[1]}${numOffset[2]}:${numOffset[3]}`;
  }
  return z;
}

function epochForZone(date,time,zone) {
  const wanted=Date.parse(`${date}T${time}Z`);
  if(!Number.isFinite(wanted))throw Error('READ_TIME_RANGE_INVALID');
  const normZone=normalizeZoneToken(zone);
  let parts;
  try{
    const dtf=new Intl.DateTimeFormat('en-CA',{timeZone:normZone,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'});
    parts=ms=>Object.fromEntries(dtf.formatToParts(ms).filter(p=>p.type!=='literal').map(p=>[p.type,p.value]));
  }catch{
    throw Error('READ_TIME_RANGE_INVALID: unknown timezone');
  }
  let result=wanted;
  for(let i=0;i<3;i++){const p=parts(result);result+=wanted-Date.parse(`${p.year}-${p.month}-${p.day}T${p.hour}:${p.minute}:${p.second}Z`);}
  const p=parts(result);
  if(`${p.year}-${p.month}-${p.day} ${p.hour}:${p.minute}:${p.second}`!==`${date} ${time}`)throw Error('READ_TIME_RANGE_INVALID');
  return {ms:result,zone:normZone};
}

export function formatXqlUtcTimestamp(ms) {
  const d=new Date(ms);
  if(!Number.isFinite(d.getTime()))throw Error('READ_TIME_RANGE_INVALID');
  const pad=n=>String(n).padStart(2,'0');
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth()+1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} +0000`;
}

export function parseAbsoluteRange(text) {
  const raw=String(text||'').trim();
  if(/\d{2}:\d{2}:\d{2}\.\d+/.test(raw)){
    throw Error('READ_TIME_RANGE_UNSUPPORTED_PRECISION: whole-second precision required');
  }
  let from,to,zone;
  const isoEndpoints=raw.match(/^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})(Z|[+-]\d{2}(?::?\d{2})?)\s+to\s+(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})(Z|[+-]\d{2}(?::?\d{2})?)$/i);
  if(isoEndpoints){
    const z1=/^[+-]\d{2}$/.test(isoEndpoints[3])?`${isoEndpoints[3]}:00`:isoEndpoints[3];
    const z2=/^[+-]\d{2}$/.test(isoEndpoints[6])?`${isoEndpoints[6]}:00`:isoEndpoints[6];
    const start=epochForZone(isoEndpoints[1],isoEndpoints[2],z1);
    const end=epochForZone(isoEndpoints[4],isoEndpoints[5],z2);
    from=start.ms;to=end.ms;
    zone=start.zone===end.zone?start.zone:`${start.zone} -> ${end.zone}`;
  }else{
    const m=raw.match(/^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})\s+to\s+(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})\s+(\S+)$/);
    if(!m)throw Error('READ_TIME_RANGE_INVALID: expected YYYY-MM-DD HH:mm:ss to YYYY-MM-DD HH:mm:ss IANA_timezone');
    const start=epochForZone(m[1],m[2],m[5]);
    const end=epochForZone(m[3],m[4],m[5]);
    from=start.ms;to=end.ms;zone=m[5];
  }
  if(from>=to)throw Error('READ_TIME_RANGE_INVALID: start must precede end');
  const fromUtc=new Date(from).toISOString();
  const toUtc=new Date(to).toISOString();
  return {from,to,zone,fromUtc,toUtc,xqlFrom:formatXqlUtcTimestamp(from),xqlTo:formatXqlUtcTimestamp(to)};
}

export function scanXqlQuery(query) {
  const text=normalizeQueryText(query);
  if(!text)return {valid:false,reason:'EMPTY_QUERY',stages:[],codeOnly:''};
  const stages=[];
  const stack=[];
  const matchingClose={'(':')','[':']','{':'}'};
  let codeChars=[];
  let stageStart=0;
  let stageCodeChars=[];
  let firstCodeStart=-1;
  let lastCodeEnd=-1;
  const pushStage=(end)=>{
    stages.push({
      raw:text.slice(stageStart,end),
      codeOnly:stageCodeChars.join(''),
      start:stageStart,
      end,
      firstCodeStart,
      lastCodeEnd
    });
    stageStart=end+1;
    stageCodeChars=[];
    firstCodeStart=-1;
    lastCodeEnd=-1;
  };
  const emitBlank=(count=1)=>{
    for(let k=0;k<count;k++){codeChars.push(' ');stageCodeChars.push(' ');}
  };
  for(let i=0;i<text.length;i++){
    const ch=text[i];
    const next=text[i+1];
    // Triple-quoted strings
    if(ch==='"'&&text.startsWith('"""',i)){
      if(firstCodeStart===-1)firstCodeStart=i;
      let j=i+3,closed=false;
      while(j<text.length){
        if(text.startsWith('"""',j)){j+=3;closed=true;break;}
        j++;
      }
      if(!closed)return {valid:false,reason:'UNCLOSED_STRING_LITERAL',stages:[],codeOnly:''};
      lastCodeEnd=j;
      emitBlank(j-i);
      i=j-1;
      continue;
    }
    // Single or double quoted or backtick strings
    if(ch==='"'||ch==="'"||ch==='`'){
      if(firstCodeStart===-1)firstCodeStart=i;
      const quote=ch;
      let j=i+1,closed=false;
      while(j<text.length){
        if(quote!=='`'&&text[j]==='\\'){j+=2;continue;}
        if(text[j]===quote){j++;closed=true;break;}
        j++;
      }
      if(!closed)return {valid:false,reason:'UNCLOSED_STRING_LITERAL',stages:[],codeOnly:''};
      lastCodeEnd=j;
      emitBlank(j-i);
      i=j-1;
      continue;
    }
    // Line comment //
    if(ch==='/'&&next==='/'){
      let j=i+2;
      while(j<text.length&&text[j]!=='\n')j++;
      emitBlank(j-i);
      i=j-1;
      continue;
    }
    // Block comment /* ... */
    if(ch==='/'&&next==='*'){
      let j=i+2,closed=false;
      while(j<text.length){
        if(text[j]==='*'&&text[j+1]==='/'){j+=2;closed=true;break;}
        j++;
      }
      if(!closed)return {valid:false,reason:'UNCLOSED_BLOCK_COMMENT',stages:[],codeOnly:''};
      emitBlank(j-i);
      i=j-1;
      continue;
    }
    if(ch==='('||ch==='['||ch==='{'){
      if(firstCodeStart===-1)firstCodeStart=i;
      lastCodeEnd=i+1;
      stack.push(matchingClose[ch]);
      codeChars.push(ch);stageCodeChars.push(ch);
      continue;
    }
    if(ch===')'||ch===']'||ch==='}'){
      if(stack.length===0||stack.at(-1)!==ch){
        return {valid:false,reason:'UNBALANCED_DELIMITERS',stages:[],codeOnly:''};
      }
      if(firstCodeStart===-1)firstCodeStart=i;
      lastCodeEnd=i+1;
      stack.pop();
      codeChars.push(ch);stageCodeChars.push(ch);
      continue;
    }
    if(ch===';'&&stack.length===0){
      return {valid:false,reason:'MULTI_STATEMENT_UNSUPPORTED',stages:[],codeOnly:''};
    }
    if(ch==='|'&&stack.length===0){
      pushStage(i);
      codeChars.push('|');
      continue;
    }
    if(!/\s/.test(ch)){
      if(firstCodeStart===-1)firstCodeStart=i;
      lastCodeEnd=i+1;
    }
    codeChars.push(ch);
    stageCodeChars.push(ch);
  }
  if(stack.length>0)return {valid:false,reason:'UNBALANCED_DELIMITERS',stages:[],codeOnly:''};
  pushStage(text.length);
  return {valid:true,text,stages,codeOnly:codeChars.join('')};
}

export function transformXsiamQueryWithTimeRange(query, rangeOrText) {
  const range=typeof rangeOrText==='string'?parseAbsoluteRange(rangeOrText):rangeOrText;
  const scan=scanXqlQuery(query);
  if(!scan.valid){
    throw Object.assign(Error(`READ_XSIAM_QUERY_UNSAFE_FOR_TIME_RANGE:${scan.reason}`),{diagnostics:{reason:scan.reason},retryable:false});
  }
  if(!scan.stages.length||scan.stages.some(s=>!s.codeOnly.trim())){
    throw Object.assign(Error('READ_XSIAM_QUERY_UNSAFE_FOR_TIME_RANGE:EMPTY_PIPELINE_STAGE'),{retryable:false});
  }
  const allCodeSegments=scan.codeOnly.split('|').map(s=>s.trim());
  for(let idx=0;idx<allCodeSegments.length;idx++){
    const seg=allCodeSegments[idx];
    if(!seg)throw Object.assign(Error('READ_XSIAM_QUERY_UNSAFE_FOR_TIME_RANGE:EMPTY_SUBQUERY_STAGE'),{retryable:false});
    if(/(?:^|\()\s*config\b/i.test(seg)){
      if(/\btimeframe\b/i.test(seg)){
        throw Object.assign(Error('READ_XSIAM_TIME_RANGE_CONFLICT:QUERY_ALREADY_HAS_CONFIG_TIMEFRAME'),{retryable:false});
      }
      if(idx!==0||/\(\s*config\b/i.test(seg)){
        throw Object.assign(Error('READ_XSIAM_QUERY_UNSAFE_FOR_TIME_RANGE:MISPLACED_CONFIG_STAGE'),{retryable:false});
      }
    }
    if(/(?:^|\()\s*(?:filter|where)\b/i.test(seg)&&/\b_time\b/i.test(seg)){
      throw Object.assign(Error('READ_XSIAM_TIME_RANGE_CONFLICT:QUERY_ALREADY_HAS_TIME_FILTER'),{retryable:false});
    }
  }
  const first=scan.stages[0];
  const firstCode=first.codeOnly.trim();
  const firstKw=(firstCode.match(/^([A-Za-z_][A-Za-z0-9_]*)/)?.[1]||'').toLowerCase();
  const timeframeClause=`timeframe between "${range.xqlFrom}" and "${range.xqlTo}"`;
  let effectiveQuery;
  if(firstKw==='config'){
    if(/^config\s*$/i.test(firstCode)){
      throw Object.assign(Error('READ_XSIAM_QUERY_UNSAFE_FOR_TIME_RANGE:EMPTY_CONFIG_STAGE'),{retryable:false});
    }
    effectiveQuery=scan.text.slice(0,first.lastCodeEnd)+` ${timeframeClause}`+scan.text.slice(first.lastCodeEnd);
  }else if(['dataset','datamodel','preset','search'].includes(firstKw)){
    effectiveQuery=scan.text.slice(0,first.firstCodeStart)+`config ${timeframeClause}\n| `+scan.text.slice(first.firstCodeStart);
  }else{
    throw Object.assign(Error(`READ_XSIAM_QUERY_UNSAFE_FOR_TIME_RANGE:UNSUPPORTED_ROOT_STAGE_${(firstKw||'UNKNOWN').toUpperCase()}`),{retryable:false});
  }
  return {
    originalQuery:normalizeQueryText(query),
    effectiveQuery:normalizeQueryText(effectiveQuery),
    timeframeClause,
    configStage:`config ${timeframeClause}`
  };
}

export function prepareXsiamSearchExecution(query, timeRange) {
  const originalQuery=normalizeQueryText(query);
  const originalQueryHash=hashQueryText(originalQuery);
  if(!timeRange){
    return {
      originalQuery,
      originalQueryHash,
      effectiveQuery:originalQuery,
      effectiveQueryHash:originalQueryHash,
      timeRangeApplied:false,
      verifiedTimeRange:null
    };
  }
  const range=parseAbsoluteRange(timeRange);
  const transformed=transformXsiamQueryWithTimeRange(originalQuery,range);
  const effectiveQueryHash=hashQueryText(transformed.effectiveQuery);
  return {
    originalQuery,
    originalQueryHash,
    effectiveQuery:transformed.effectiveQuery,
    effectiveQueryHash,
    timeRangeApplied:true,
    verifiedTimeRange:{
      from:range.from,
      to:range.to,
      zone:range.zone,
      fromUtc:range.fromUtc,
      toUtc:range.toUtc,
      xqlFrom:range.xqlFrom,
      xqlTo:range.xqlTo,
      method:'XQL_CONFIG_TIMEFRAME',
      uiCoverageRange:{
        required:false,
        reason:'Native XQL config timeframe between overrides UI time picker'
      },
      effectiveXqlTimeRange:{
        from:range.from,
        to:range.to,
        fromUtc:range.fromUtc,
        toUtc:range.toUtc,
        lowerInclusive:true,
        upperBoundarySemantics:'SECOND_PRECISION_END_EXCLUDES_SUBSECOND_EVENTS',
        syntax:transformed.configStage
      },
      verified:true
    }
  };
}

export async function applyXsiamTimeRange(page,text,onProgress=()=>{}) {
  try{return await applyRange(page,text,onProgress);}catch(firstError){
    if(String(firstError?.message||'').startsWith('READ_TIME_RANGE_TIME_VERIFICATION_FAILED')){
      const preset24=page.getByText('24 hours',{exact:true}).filter({visible:true}).first();
      if(await preset24.count().catch(()=>0)){
        try{
          await preset24.dispatchEvent('click',{},{timeout:5000});
          await page.locator('.p-datepicker').first().waitFor({state:'hidden',timeout:5000}).catch(()=>{});
          await new Promise(r=>setTimeout(r,400));
          return await applyRange(page,text,onProgress);
        }catch(retryError){firstError=retryError;}
      }
    }
    const error=firstError;
    let probe=null;
    if(String(error?.message||'').startsWith('READ_TIME_RANGE_TIME_VERIFICATION_FAILED:1:0:')){
      const hh=page.getByPlaceholder('HH',{exact:true}).filter({visible:true}).nth(1);
      const mm=page.getByPlaceholder('MM',{exact:true}).filter({visible:true}).nth(1);
      const hhBefore=await hh.inputValue().catch(()=>null);
      const mmBefore=await mm.inputValue().catch(()=>null);
      await hh.focus().catch(()=>{});
      await hh.press('ArrowUp').catch(()=>{});
      await new Promise(r=>setTimeout(r,300));
      const hhAfterUp=await hh.inputValue().catch(()=>null);
      await mm.focus().catch(()=>{});
      await mm.press('ArrowDown').catch(()=>{});
      await new Promise(r=>setTimeout(r,300));
      const mmAfterDown=await mm.inputValue().catch(()=>null);
      probe={hhBefore,hhAfterUp,mmBefore,mmAfterDown};
    }
    const diagnostics=await page.evaluate(()=>({
      applyContainerText:([...document.querySelectorAll('button')].find(b=>b.innerText?.trim()==='Apply')?.closest('div,section')?.parentElement?.innerText||'').slice(0,400),
      activeElement:document.activeElement?{tag:document.activeElement.tagName,placeholder:document.activeElement.getAttribute('placeholder'),value:document.activeElement.value,className:document.activeElement.className}:null,
      timeInputs:[...document.querySelectorAll('input.tp-input-control')].filter(e=>e.getClientRects().length).map(e=>({unit:e.placeholder,value:e.value,disabled:e.disabled,readOnly:e.readOnly,className:e.className})),
      calendars:[...document.querySelectorAll('.p-datepicker')].filter(e=>e.getClientRects().length).map(e=>({title:e.querySelector('.p-datepicker-title')?.innerText,selected:e.querySelector('.p-highlight')?.textContent.trim()}))
    })).catch(()=>null);
    await page.keyboard.press('Escape').catch(()=>{});
    throw Object.assign(Error('READ_XSIAM_TIME_RANGE_FAILED'),{diagnostics:{cause:error.message,probe,...diagnostics},retryable:false});
  }
}
async function applyRange(page,text,onProgress) {
  const range=parseAbsoluteRange(text);
  const local=await page.evaluate(({from,to})=>[from,to].map(ms=>{const d=new Date(ms);return {year:d.getFullYear(),month:d.getMonth(),day:d.getDate(),time:[d.getHours(),d.getMinutes(),d.getSeconds()].map(n=>String(n).padStart(2,'0'))};}),range);
  const calendars=page.locator('.p-datepicker').filter({visible:true});
  const open=async()=>{
    if(await calendars.count()===2)return;
    const calendar=page.getByText('Calendar',{exact:true}).filter({visible:true});
    if(!await calendar.count()){
      const picker=page.getByRole('button',{name:/^(Last\s+\d+\s+|\d+\s+(?:hours?|days?)|.*\d{4}.*-.*\d{4})/i}).filter({visible:true}).first();
      if(!await picker.count())throw Error('READ_TIME_RANGE_CONTROL_NOT_FOUND');
      await picker.dispatchEvent('click',{},{timeout:5000});
    }
    await calendar.dispatchEvent('click',{},{timeout:5000});
    await calendars.nth(1).waitFor({state:'visible',timeout:5000});
  };
  const selectDay=async(index,wanted)=>{
    const cal=calendars.nth(index);
    for(let i=0;i<240;i++){
      const title=await cal.locator('.p-datepicker-title').innerText({timeout:5000});
      const match=title.match(/([A-Za-z]+)\s*(\d{4})/);
      const month=match?new Date(`${match[1]} 1, ${match[2]}`).getMonth():NaN;
      if(!Number.isFinite(month))throw Object.assign(Error('READ_TIME_RANGE_CALENDAR_UNRECOGNIZED'),{diagnostics:{title}});
      const delta=(wanted.year-Number(match[2]))*12+wanted.month-month;
      if(!delta)break;
      if(i===239)throw Error('READ_TIME_RANGE_CALENDAR_LIMIT');
      await cal.locator(delta<0?'.p-datepicker-prev':'.p-datepicker-next').dispatchEvent('click',{},{timeout:5000});
    }
    const selected=cal.locator('td:not(.p-datepicker-other-month) > .p-highlight');
    if(await selected.count()&&(await selected.innerText({timeout:5000})).trim()===String(wanted.day))return;
    const day=cal.locator('td:not(.p-datepicker-other-month) > span:not(.p-disabled)').filter({hasText:new RegExp(`^${wanted.day}$`)});
    await day.dispatchEvent('click');
    await page.waitForFunction(({index,day})=>{const calendars=[...document.querySelectorAll('.p-datepicker')].filter(e=>e.getClientRects().length);return calendars[index]?.querySelector('td:not(.p-datepicker-other-month) > .p-highlight')?.textContent.trim()===String(day);},{index,day:wanted.day},{timeout:5000,polling:100});
    if((await cal.locator('td:not(.p-datepicker-other-month) > .p-highlight').innerText({timeout:5000})).trim()!==String(wanted.day))throw Error('READ_TIME_RANGE_DATE_VERIFICATION_FAILED');
  };
  onProgress('OPEN_CALENDAR');
  await open();
  onProgress('SELECT_START_DATE');
  await selectDay(0,local[0]);
  onProgress('SELECT_END_DATE');
  await selectDay(1,local[1]);
  const readSideSeconds=async(side)=>{
    const vals=[];
    for(let unit=0;unit<3;unit++){
      vals.push(Number(await page.getByPlaceholder(['HH','MM','SS'][unit],{exact:true}).filter({visible:true}).nth(side).inputValue({timeout:5000})));
    }
    return vals[0]*3600+vals[1]*60+vals[2];
  };
  const wantedSeconds=s=>{const t=local[s].time.map(Number);return t[0]*3600+t[1]*60+t[2];};
  const curStartSec=await readSideSeconds(0).catch(()=>0);
  const curEndSec=await readSideSeconds(1).catch(()=>0);
  const sameDay=local[0].year===local[1].year&&local[0].month===local[1].month&&local[0].day===local[1].day;
  const sideOrder=(sameDay&&(wantedSeconds(0)>curEndSec||curStartSec<=wantedSeconds(1)))?[1,0]:[0,1];
  for(const side of sideOrder)for(let unit=0;unit<3;unit++){
    const input=page.getByPlaceholder(['HH','MM','SS'][unit],{exact:true}).filter({visible:true}).nth(side);
    const wanted=Number(local[side].time[unit]);
    const padded=String(wanted).padStart(2,'0');
    onProgress(`SET_TIME_${side}_${unit}`);
    const initialVal=Number(await input.inputValue({timeout:5000}));
    if(initialVal===wanted){
      await new Promise(resolve=>setTimeout(resolve,150));
      continue;
    }
    // Tier 1: Try native ClipboardEvent('paste') since XSIAM's tp-input-control binds a paste listener,
    // and verify the value survives blur (proving Angular model accepted it rather than reverting on blur).
    const pastedOk=await input.evaluate((el,val)=>{
      el.focus();
      el.select();
      try{
        const dt=new DataTransfer();
        dt.setData('text/plain',val);
        el.dispatchEvent(new ClipboardEvent('paste',{clipboardData:dt,bubbles:true,cancelable:true}));
      }catch{}
      return el.value;
    },padded).catch(()=>'');
    if(pastedOk===padded){
      await input.evaluate(el=>{el.dispatchEvent(new FocusEvent('blur',{bubbles:true}));}).catch(()=>{});
      await new Promise(resolve=>setTimeout(resolve,200));
      if(Number(await input.inputValue({timeout:5000}))===wanted){
        await new Promise(resolve=>setTimeout(resolve,200));
        continue;
      }
    }
    // Tier 2: Step via KeyboardEvent('keydown') directly in page context (avoids Playwright rAF stability waits when Edge is minimized).
    await input.evaluate(el=>el.focus()).catch(()=>{});
    let stalled=0;
    let movedSteps=0;
    let triedTypeFallback=false;
    for(let step=0;step<140;step++){
      const current=Number(await input.inputValue({timeout:5000}));
      if(current===wanted)break;
      onProgress(`SET_TIME_${side}_${unit}:${current}->${wanted}`);
      const up=current<wanted;
      const keyName=up?'ArrowUp':'ArrowDown';
      await input.evaluate((el,{keyName,code})=>{
        el.focus();
        el.dispatchEvent(new KeyboardEvent('keydown',{key:keyName,code:keyName,keyCode:code,which:code,bubbles:true,cancelable:true}));
      },{keyName,code:up?38:40}).catch(()=>{});
      const expectedNext=current+(up?1:-1);
      let next=current;
      const pollLimit=(movedSteps===0&&stalled<2)?15:50;
      for(let poll=0;poll<pollLimit&&next!==expectedNext;poll++){
        await new Promise(resolve=>setTimeout(resolve,40));
        next=Number(await input.inputValue({timeout:5000}));
      }
      if(next!==expectedNext){
        if(next===current&&movedSteps===0&&stalled>=2&&!triedTypeFallback){
          triedTypeFallback=true;
          await input.focus({timeout:5000}).catch(()=>{});
          await input.selectText({timeout:5000}).catch(()=>{});
          await input.pressSequentially(padded,{delay:30,timeout:5000}).catch(()=>{});
          await input.dispatchEvent('input',{bubbles:true}).catch(()=>{});
          await input.dispatchEvent('change',{bubbles:true}).catch(()=>{});
          await input.press('Tab',{timeout:5000}).catch(()=>{});
          await new Promise(resolve=>setTimeout(resolve,300));
          const typedVal=await input.inputValue({timeout:5000});
          if(typedVal!==''&&Number(typedVal)===wanted)break;
          await input.evaluate(el=>el.focus()).catch(()=>{});
        }
        if(next===current&&++stalled<12){
          await input.evaluate(el=>el.focus()).catch(()=>{});
          await new Promise(resolve=>setTimeout(resolve,120));
          continue;
        }
        break;
      }
      stalled=0;
      movedSteps++;
      await new Promise(resolve=>setTimeout(resolve,next===wanted?300:35));
    }
    // Let debounced Angular/UI state settle after finishing this field.
    await new Promise(resolve=>setTimeout(resolve,250));
    if(Number(await input.inputValue({timeout:5000}))!==wanted)throw Error('READ_TIME_RANGE_TIME_VERIFICATION_FAILED:'+side+':'+unit+':'+local[side].time[unit]);
  }
  onProgress('APPLY_TIME_RANGE');
  await page.getByRole('button',{name:'Apply',exact:true}).filter({visible:true}).dispatchEvent('click',{},{timeout:5000});
  await calendars.first().waitFor({state:'hidden',timeout:5000});
  // Reopen and verify the committed values, rather than trusting the Apply click.
  onProgress('VERIFY_COMMITTED_TIME_RANGE');
  await open();
  for(let side=0;side<2;side++){
    const title=await calendars.nth(side).locator('.p-datepicker-title').innerText({timeout:5000});
    const match=title.match(/([A-Za-z]+)\s*(\d{4})/);
    const day=await calendars.nth(side).locator('td:not(.p-datepicker-other-month) > .p-highlight').innerText({timeout:5000});
    if(!match||Number(match[2])!==local[side].year||new Date(`${match[1]} 1, ${match[2]}`).getMonth()!==local[side].month||Number(day)!==local[side].day)throw Error('READ_TIME_RANGE_COMMIT_VERIFICATION_FAILED');
    for(let unit=0;unit<3;unit++)if(Number(await page.getByPlaceholder(['HH','MM','SS'][unit],{exact:true}).filter({visible:true}).nth(side).inputValue({timeout:5000}))!==Number(local[side].time[unit]))throw Error('READ_TIME_RANGE_COMMIT_VERIFICATION_FAILED');
  }
  await page.getByRole('button',{name:'Apply',exact:true}).filter({visible:true}).dispatchEvent('click',{},{timeout:5000});
  await calendars.first().waitFor({state:'hidden',timeout:5000});
  return {...range,verified:true};
}
