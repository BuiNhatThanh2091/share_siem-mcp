export const gateway=u=>u.protocol==='https:'&&u.hostname.endsWith('.your-domain.example.com');
export function managed(u){
 return gateway(u)||u.origin==='https://qradar-internal.your-domain.example.com'||
   u.hostname==='your-xsiam.xdr.sg.paloaltonetworks.com'||u.hostname==='sso.paloaltonetworks.com';
}
export function loginUrl(u){
 return /(?:^|[\/#.!_-])(?:login|logon|signin|sign-in|authenticate|sso|saml2?)(?:$|[\/.?#_-])/i.test(u.pathname+u.hash.split('?')[0])
   ||u.hostname==='sso.paloaltonetworks.com'||u.hostname==='login.your-domain.example.com';
}
export function appUrl(u){
 if(!managed(u)||loginUrl(u)||u.hostname==='users.your-domain.example.com')return false;
 return (/^\/(?:s\/[\w-]+\/)?app\//.test(u.pathname)||
 /^\/console\/qradar\/jsp\/QRadar\.jsp$/.test(u.pathname)||
 /^\/index\.html$/.test(u.pathname)&&/^#!\/(case|alert|dashboard|task|observable)/.test(u.hash)||
 u.hostname==='your-xsiam.xdr.sg.paloaltonetworks.com'&&u.pathname!=='/');
}
export async function inspectTab(p){
 const u=new URL(p.url());
 if(!managed(u))return null;
 const info=await p.evaluate(()=>{
   const form=[...document.querySelectorAll('input[type=password],input[autocomplete="one-time-code"],input[autocomplete="username"]')].some(e=>e.getClientRects().length);
   const loaded=document.readyState!=='loading'&&!form&&
     (location.pathname.endsWith('/QRadar.jsp')?!!document.querySelector('#TAB_EVENTVIEWER'):
      !!document.body?.innerText.trim()&&!/^loading[. …]*$/i.test(document.body.innerText.trim()));
   return {form,loaded,focused:document.visibilityState==='visible'};
 }).catch(()=>null);
 return {host:u.hostname,loginPage:loginUrl(u)||!!info?.form,ready:appUrl(u)&&!!info?.loaded,focused:info?.focused};
}
