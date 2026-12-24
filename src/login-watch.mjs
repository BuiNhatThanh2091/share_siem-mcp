import {managed,loginUrl,appUrl} from './login-state.mjs';

// Each page completes independently. Never use an already open dashboard as
// evidence that a different login has succeeded.
export function loginWatch(){
 const states=new Map();
 function track(page,fresh=false){
   if(states.has(page))return;
   const url=new URL(page.url());
   const state={armed:managed(url)&&loginUrl(url),fresh,stable:0};
   states.set(page,state);
   if(fresh&&page.opener)void page.opener().then(opener=>{
     if(states.get(opener)?.armed)state.armed=true;
   }).catch(()=>{});

   page.on('framenavigated',frame=>{
     if(frame!==page.mainFrame())return;
     const next=new URL(page.url());
     if(managed(next)&&loginUrl(next))state.armed=true;
     if(!appUrl(next))state.stable=0;
   });
   page.on('close',()=>states.delete(page));
 }
 function check(page,tab){
   const s=states.get(page);
   if(!s||page.isClosed())return false;
   if(tab?.loginPage)s.armed=true;
   if(!tab?.ready||tab.loginPage||!appUrl(new URL(page.url()))){
     s.stable=0;
     return false;
   }
   // A manually opened tab can finish SSO without a visible password form.
   if(s.fresh&&tab.focused)s.armed=true;
   s.fresh=false;
   if(!s.armed)return false;
   return ++s.stable>=2;
 }
 function hidden(){
   for(const s of states.values()){
     if(s.stable){s.armed=false;s.stable=0}
     s.fresh=false;
   }
 }
 return {track,check,hidden,clear:()=>states.clear()};
}
