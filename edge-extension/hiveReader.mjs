// Probe only the injector. Execute the actual read once on a responsive tab.
export async function withHiveReader(tabs,read){
  const origin='https://sirpmain.your-domain.example.com';
  if(!tabs.length)throw Error('THEHIVE_TAB_REQUIRED');
  async function probe(tab){
    if(tab.discarded||tab.frozen)throw Error('INACTIVE');
    const [out]=await chrome.scripting.executeScript({target:{tabId:tab.id},world:'MAIN',func:()=>{
      if(location.origin!=='https://sirpmain.your-domain.example.com'||location.pathname!=='/index.html')return false;
      const root=document.querySelector('[ng-app]')||document.documentElement;
      return Boolean((window.angular?.element(root).injector()||window.angular?.element(document.body).injector())?.get('$http'));
    }});
    if(!out?.result)throw Error('NOT_READY');
    return tab;
  }
  const choose=(list,ms)=>Promise.race([Promise.any(list.map(probe)).catch(()=>null),
    new Promise(resolve=>setTimeout(()=>resolve(null),ms))]);
  const ready=await choose(tabs,1800);
  if(ready)return read(ready);
  const temp=await chrome.tabs.create({active:false,windowId:tabs[0].windowId,url:origin+'/index.html#!/cases'});
  try{
    const until=Date.now()+6500;
    while(Date.now()<until){
      await new Promise(resolve=>setTimeout(resolve,350));
      const current=await chrome.tabs.get(temp.id);
      if(current.status!=='complete'||!current.url)continue;
      if(new URL(current.url).origin!==origin)throw Error('THEHIVE_LOGIN_REQUIRED');
      if(await choose([current],500))return await read(current);
    }
    throw Error('THEHIVE_NO_RESPONSIVE_TAB');
  }finally{
    const tab=await chrome.tabs.get(temp.id).catch(()=>null);
    if(tab&&!tab.active)await chrome.tabs.remove(temp.id).catch(()=>{});
  }
}

