export async function xsiamStream({headers,threadId,prompt}) {
 const signal=AbortSignal.timeout(25000);
 const r=await fetch('/api/v1/stream/agentix/chat/conversations/events',{method:'POST',mode:'same-origin',redirect:'error',headers:{...headers,'Content-Type':'application/json',Accept:'text/event-stream'},body:JSON.stringify({threadId}),signal});
 if(!r.ok||!r.headers.get('content-type')?.includes('text/event-stream'))return {state:'STREAM_UNAVAILABLE',threadId};
 const reader=r.body.pipeThrough(new TextDecoderStream()).getReader();
 let buffer='',matched=false,text='',done=false,active=false;
 try{
 for(;;){
 const chunk=await reader.read();
 if(chunk.done){done=!active;break}
 buffer+=chunk.value;
 const lines=buffer.split(/\r?\n/);buffer=lines.pop();
 for(const line of lines){
 if(!line.startsWith('data:'))continue;
 let e;try{e=JSON.parse(line.slice(5))}catch{continue}
 if(e.type==='MESSAGES_SNAPSHOT'){
 const messages=e.messages||[];
 const i=messages.findLastIndex(m=>m.role==='user');
 matched=!!messages[i]&&messages[i].content===prompt;
 const last=messages.at(-1);
 text=matched&&last?.role==='assistant'&&typeof last.content==='string'?last.content:'';
 }
 if(e.type==='RUN_STARTED')active=true;
 if(e.type==='TEXT_MESSAGE_START')text='';
 if(e.type==='TEXT_MESSAGE_CONTENT'&&matched)text+=e.delta||'';
 if(e.type==='RUN_ERROR')return {threadId,state:'FAILED'};
 if(e.type==='RUN_FINISHED'){done=true;break}
 }
 if(done)break;
 }
 }catch(err){if(!signal.aborted)throw err}
 finally{await reader.cancel().catch(()=>{})}
 if(!matched)return {threadId,state:'PROMPT_NOT_VERIFIED'};
 return {threadId,state:done&&text?'COMPLETE':text&&!active?'SNAPSHOT':'PENDING',responseText:text};
}
