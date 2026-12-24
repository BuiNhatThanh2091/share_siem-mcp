import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {fileURLToPath} from 'node:url';
import {chromium} from 'playwright';
import {withPages} from './cases.mjs';
import {loginWatch} from './login-watch.mjs';
import {inspectTab,managed} from './login-state.mjs';

async function apply(mode){
 const {stdout}=await promisify(execFile)('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',fileURLToPath(new URL('../window.ps1',import.meta.url)),mode],{windowsHide:true,timeout:15000});
 return JSON.parse(stdout);
}

const watcher=loginWatch();
let observer,connecting,interval,busy=false,stopped=false;
async function connectObserver(){
 if(observer?.isConnected())return observer;
 if(!connecting)connecting=chromium.connectOverCDP('http://127.0.0.1:43139',{noDefaults:true,timeout:5000}).then(async b=>{
   if(stopped){await b.close();return}
   observer=b;
   const ctx=b.contexts()[0];
   ctx.on('page',page=>watcher.track(page,true));
   ctx.pages().forEach(page=>watcher.track(page));
   b.once('disconnected',()=>{watcher.clear()});
   return b;
 }).finally(()=>{connecting=null});
 return connecting;
}
async function tick(){
 if(busy||stopped)return;
 busy=true;
 try{
   const browser=await connectObserver();
   if(!browser)return;
   const pages=browser.contexts()[0].pages();
   const states=await Promise.all(pages.map(async p=>{
     if(!managed(new URL(p.url())))return null;
     return Promise.race([inspectTab(p),new Promise(resolve=>setTimeout(()=>resolve(null),2000).unref())]);
   }));
   if(stopped||browser!==observer)return;
   let hide=false;
   for(const [i,p] of pages.entries()){
     if(watcher.check(p,states[i]))hide=true;
   }
   if(hide&& (await apply('hide')).visible===0)watcher.hidden();
 }catch{/* Retry on the next tick, including a failed hide. */}finally{busy=false}
}
export function watchLogins(){
 if(interval)return;
 stopped=false;
 interval=setInterval(tick,3000);
 interval.unref();
 void tick();
}
export async function stopWatching(){
 stopped=true;clearInterval(interval);interval=null;
 await observer?.close().catch(()=>{});
}
export async function windows(mode){
 if(mode==='reveal')return apply('show');
 const state=await apply(mode);
 if(mode==='hide'&&state.visible===0)watcher.hidden();
 if(mode==='show')watchLogins();
 const tabs=await withPages(async pages=>(await Promise.all(pages.map(inspectTab))).filter(Boolean));
 return {...state,tabs,...(mode==='show'?{autoHideHosts:tabs.filter(t=>t.loginPage).map(t=>t.host),watching:true}:{})};
}
