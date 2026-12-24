// CDP hidden targets are not exposed as Playwright pages.
export async function hidden(tab,fn){
 const ctx=tab.context();
 const root=await ctx.browser().newBrowserCDPSession();
 let targetId;
 try{
 ({targetId}=await root.send('Target.createTarget',{url:'about:blank',background:true,hidden:true}));
 const {sessionId}=await root.send('Target.attachToTarget',{targetId,flatten:false});
 let id=0;
 const handlers=new Map();
 let ready;
 const incoming=new Promise(resolve=>{ready=resolve});
 root.on('Target.receivedMessageFromTarget',ev=>{
 if(ev.sessionId!==sessionId)return;
 const m=JSON.parse(ev.message);
 if(m.id){handlers.get(m.id)?.(m);handlers.delete(m.id);return}
 if(m.method!=='Network.requestWillBeSent')return;
 const req=m.params.request;
 if(!req.url.startsWith('https://your-xsiam.xdr.sg.paloaltonetworks.com/api/webapp/'))return;
 const headers=Object.fromEntries(Object.entries(req.headers).map(([k,v])=>[k.toLowerCase(),v]));
 if(headers['x-csrf-token'])ready(headers);
 });
 async function send(method,params={},timeout=35000){
 const key=++id;
 let timer;
 const reply=new Promise((resolve,reject)=>{
 handlers.set(key,m=>m.error?reject(Error('WORKER_PROTOCOL_ERROR')):resolve(m.result));
 timer=setTimeout(()=>reject(Error('WORKER_TIMEOUT')),timeout);
 });
 try{
 await root.send('Target.sendMessageToTarget',{sessionId,message:JSON.stringify({id:key,method,params})});
 return await reply;
 }finally{clearTimeout(timer);handlers.delete(key)}
 }
 await send('Network.enable');
 await send('Page.navigate',{url:'https://your-xsiam.xdr.sg.paloaltonetworks.com/dashboard'});
 const timer=setTimeout(()=>ready(null),22000);
 const meta=await incoming;
 clearTimeout(timer);
 if(!meta)throw Error('XSIAM_SESSION_IDLE');
 const evaluate=async (callback,args)=>{
 const result=await send('Runtime.evaluate',{expression:'('+callback.toString()+')('+JSON.stringify(args)+')',returnByValue:true,awaitPromise:true});
 if(result.exceptionDetails)throw Error('AGENTIC_STREAM_ERROR');
 return result.result.value;
 };
 return await fn({context:()=>ctx,evaluate},meta);
 }finally{
 if(targetId)await root.send('Target.closeTarget',{targetId}).catch(()=>{});
 await root.detach();
 }
}
