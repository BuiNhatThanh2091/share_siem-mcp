// Create the worker without foregrounding the existing Edge window.
export async function worker(tab){
 const ctx=tab.context();
 const session=await ctx.browser().newBrowserCDPSession();
 try{
 const marker='about:blank#siem-'+crypto.randomUUID();
 const {targetId}=await session.send('Target.createTarget',{url:marker,background:true});
 for(let i=0;i<80;i++){
 const page=ctx.pages().find(t=>t.url()===marker);
 if(page)return page;
 await new Promise(r=>setTimeout(r,100));
 }
 await session.send('Target.closeTarget',{targetId}).catch(()=>{});
 throw Error('WORKER_TAB_TIMEOUT');
 }finally{await session.detach()}
}


