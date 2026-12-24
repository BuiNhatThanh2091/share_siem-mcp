import {gateway,loginUrl} from './login-state.mjs';
import {withPages} from './cases.mjs';
import {windows} from './windows.mjs';
import {sites} from './session.mjs';
import {setTimeout as sleep} from 'node:timers/promises';

const routes={
 qr:[sites.qr,'https://qradar-internal.your-domain.example.com/console/qradar/jsp/QRadar.jsp'],
 elk:[sites.elk],
 ocb:['https://your-xsiam.xdr.sg.paloaltonetworks.com/issues'],
 hive:['https://sirpmain.your-domain.example.com/index.html#!/cases']
};
export function platform(name,args){
 if(name==='siem_trace')return args.platform==='qradar'?'qr':args.platform==='elastic'?'elk':null;
 if(name.startsWith('xsiam_'))return 'ocb';
 if(name.includes('thehive'))return 'hive';
 if(name.includes('qradar'))return 'qr';
 if(name.includes('elastic'))return 'elk';
 return null;
}
function targetSpace(space){
 const u=new URL(space);
 if(!gateway(u)||u.username||u.password||!/^\/s\/[\w-]+$/.test(u.pathname)||u.origin+u.pathname!==space)throw Error('INVALID_ELASTIC_SPACE');
 return space;
}
export function classify(site,url,space){
 const u=new URL(url);
 if(site==='elk'){
   if(!gateway(u))return 'outside';
   if(space&&new URL(targetSpace(space)).origin!==u.origin)return 'outside';
   if(space&&u.pathname.startsWith('/s/')&&!url.startsWith(space+'/'))return 'outside';
   if(loginUrl(u))return 'login';
   return /^\/s\/[\w-]+\/app\//.test(u.pathname)?'app':'other';
 }
 if(!routes[site].some(path=>new URL(path).origin===u.origin))return 'outside';
 if(loginUrl(u))return 'login';
 const ready={qr:/^\/console\/qradar\/jsp\/QRadar\.jsp$/,ocb:/^\/issues(?:\/|$)/,hive:/^\/index\.html$/};
 return ready[site].test(u.pathname)?'app':'other';
}
async function ready(p,site,space){
 if(p.isClosed()||classify(site,p.url(),space)!=='app')return false;
 if(site==='hive'){
 const c=await p.context().newCDPSession(p);
 try{await c.send('Page.setWebLifecycleState',{state:'active'})}finally{await c.detach()}
 }
 return p.evaluate(site=>{
 if(document.readyState==='loading'||document.querySelector('input[type=password]'))return false;
 if(site==='qr')return !!document.querySelector('#TAB_EVENTVIEWER');
 if(site==='hive')return /^#!\/(case|alert|dashboard)/.test(location.hash);
 return document.body.innerText.trim().length>100;
 },site).catch(()=>false);
}
let current;
export function waiting(){return !!current}
export async function loginTabs(site,force,pages,visibility=windows,pause=sleep,space){
 if(site==='elk')space=targetSpace(space??new URL(sites.elk).origin+'/s/bms');
 const initial=new Set(pages);
 const candidates=pages.filter(p=>classify(site,p.url(),space)!=='outside');
 const app=candidates.find(p=>classify(site,p.url(),space)==='app');
 if(!force&&app){
 for(const t of candidates)if(await ready(t,site,space))return false;
 }
 let p=candidates.find(p=>classify(site,p.url(),space)==='login');
 if(!p){
 if(app&&await app.locator('input[type=password]').count().catch(()=>0))p=app;
 else if(app&&force&&site!=='ocb')p=app;
 else p=await pages[0].context().newPage();
 const target=site==='elk'?(app?.url()??space+'/app/security/alerts'):routes[site].find(path=>candidates.some(t=>t.url().startsWith(new URL(path).origin+'/')))||routes[site][0];
 await p.goto(target,{waitUntil:'domcontentloaded',timeout:30000});
 if(await ready(p,site,space)){
   await pause(1500);
   if(await ready(p,site,space)){await visibility('hide');return true;}
 }
 }
 await visibility('reveal');
 await p.bringToFront();
 const streaks=new Map();
 const ctx=p.context?.();
 while(true){
 await pause(1500);
 const opened=(ctx?.pages()??[]).filter(t=>t!==p&&!initial.has(t)&&!t.isClosed());
 if(p.isClosed()&&!opened.some(t=>classify(site,t.url(),space)!=='outside'))throw Error('LOGIN_TAB_CLOSED');
 if(!p.isClosed()){
 if(site==='elk'&&classify(site,p.url())==='app'&&classify(site,p.url(),space)!=='app'&&new URL(p.url()).origin===new URL(space).origin){
   await p.goto(space+'/app/security/alerts',{waitUntil:'domcontentloaded'});
 }
 if(site==='ocb'&&p.url().startsWith('https://your-xsiam.xdr.sg.paloaltonetworks.com/dashboard')){
 await p.goto(routes.ocb[0],{waitUntil:'domcontentloaded'});
 }
 }
 for(const t of [p,...opened]){
 const stable=await ready(t,site,space)?(streaks.get(t)??0)+1:0;
 streaks.set(t,stable);
 if(stable>=2){
 await visibility('hide');
 return true;
 }
 }
 }
}
export async function ensureLogin(site,force=false,space){
 if(!site)return false;
 while(current){
 if(current.site===site&&current.space===space)return current.promise;
 await current.promise.catch(()=>{});
 }
 const promise=withPages(pages=>loginTabs(site,force,pages,windows,sleep,space));
 current={site,space,promise};
 try{return await promise}finally{current=null}
}
export async function runAuthenticated(name,input,run){
 if(input.browserSource==='edge_extension')return run(input);
 if(name==='thehive_investigate'&&['guide','trace','preview'].includes(input.step))return run(input);
 if(name==='xsiam_mode_a'&&!['begin','submit','resume','poll'].includes(input.step))return run(input);
 const site=platform(name,input);
 if(!site||name==='elastic_spaces'||name==='elastic_alerts_tabs')return run(input);
 if((site==='qr'&&process.env.QRADAR_SEC&&name==='siem_qradar')||(site==='elk'&&!input.spaceUrl&&process.env.ELASTIC_API_KEY))return run(input);
 const space=site==='elk'?input.spaceUrl:undefined;
 await ensureLogin(site,false,space);
 try{return await run(input)}
 catch(e){
 if(!/^(LOGIN_REQUIRED|EXPECTED_JSON_CHECK_LOGIN|WEB_HTTP_401|XSIAM_SESSION_IDLE|SIEM_TAB_REQUIRED|THEHIVE_TAB_REQUIRED|ISSUES_TAB_REQUIRED)$/.test(e.message))throw e;
 if(name==='xsiam_mode_a'||name==='thehive_investigate'||name==='thehive_close_only'||name==='thehive_fill_close'||(name==='xsiam_agentic'&&!input.readExisting&&!input.threadId))throw e;
 await ensureLogin(site,true,space);
 return run(input);
 }
}





