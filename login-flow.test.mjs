import test from 'node:test';
import assert from 'node:assert/strict';
import {loginTabs,platform,classify} from './src/login-flow.mjs';
const origin='https://qradar-internal.your-domain.example.com';
const login=origin+'/console/logon.jsp';
const app=origin+'/console/qradar/jsp/QRadar.jsp';
function page(url,events){
 return {url:()=>url,isClosed:()=>false,evaluate:async()=>true,bringToFront:async()=>events.push('front')};
}
test('wait for actual app after SSO and two stable checks before hiding',async()=>{
 const events=[],p=page(login,events);
 const steps=['https://sso.example.org/',app,login,app,app];
 await loginTabs('qr',false,[p],m=>events.push(m),async()=>{
 const next=steps.shift();assert.ok(next);p.url=()=>next;
 });
 assert.deepEqual(events,['reveal','front','hide']);assert.equal(steps.length,0);
});
test('an authenticated tab wins over stale login tabs',async()=>{
 const events=[];
 assert.equal(await loginTabs('qr',false,[page(login,events),page(app,events)],m=>events.push(m)),false);
 assert.deepEqual(events,[]);
});
test('platform and tenant boundaries',()=>{
 assert.equal(classify('qr','https://example.org/console/logon.jsp'),'outside');
 assert.equal(classify('hive','https://sirpmain.your-domain.example.com/index.html#!/login'),'login');
 assert.equal(platform('siem_trace',{platform:'elastic'}),'elk');
 assert.equal(platform('siem_xsiam',{}),null);
 assert.equal(platform('soc_hsp_backlog',{}),null);
});
test('ELK HSC waits through SSO, hides after two ready checks and ignores BMS',async()=>{
 const events=[],space='https://hsc.your-domain.example.com/s/hsc';
 const p=page('https://hsc.your-domain.example.com/login',events);
 const steps=['https://users.your-domain.example.com/login',space+'/app/security/alerts',space+'/app/security/alerts'];
 await loginTabs('elk',false,[page('https://bms.your-domain.example.com/s/bms/app/discover',events),p],m=>events.push(m),async()=>{
   const next=steps.shift();assert.ok(next);p.url=()=>next;
 },space);
 assert.deepEqual(events,['reveal','front','hide']);
 assert.equal(steps.length,0);
});
test('ELK preserves tenant boundaries for shared gateways',()=>{
 const root='https://bms.your-domain.example.com/s/';
 assert.equal(classify('elk',root+'vtgs/app/discover',root+'bms'),'outside');
 assert.equal(classify('elk',root+'vtgs/app/discover',root+'vtgs'),'app');
 assert.equal(classify('elk','https://example.org/s/hsc/app/discover'),'outside');
});
import {EventEmitter} from 'node:events';
import {loginWatch} from './src/login-watch.mjs';
import {appUrl,loginUrl} from './src/login-state.mjs';
function observed(url){
 const p=Object.assign(new EventEmitter(),page(url,[]));
 p.mainFrame=()=>p;
 p.go=next=>{p.url=()=>next;p.emit('framenavigated',p)};
 return p;
}
const yourplatform='https://login.your-domain.example.com/';
const sso='https://sso.paloaltonetworks.com/';
const dashboard='https://hsc.your-domain.example.com/s/hsc/app/security/alerts';
const ok={ready:true,focused:true};
for(const [name,start,end] of [
 ['ELK',yourplatform,dashboard],
 ['QRadar',login,app],
 ['XSIAM',sso,'https://your-xsiam.xdr.sg.paloaltonetworks.com/issues'],
 ['TheHive','https://sirpmain.your-domain.example.com/index.html#!/login','https://sirpmain.your-domain.example.com/index.html#!/cases']
]){
 test(name+' hides independently of stale logins and only once',()=>{
  const watch=loginWatch(),p=observed(start),other=observed(sso);
  watch.track(p);watch.track(other);
  watch.check(other,{loginPage:true,focused:true});
  p.go(end);
  assert.equal(watch.check(p,ok),false);
  assert.equal(watch.check(p,ok),true);
  watch.hidden();
  assert.equal(watch.check(p,ok),false);
  assert.equal(watch.check(p,ok),false);
 });
}
test('manual SSO opens a fresh app, pre-existing dashboard does not trigger',()=>{
 const watch=loginWatch(),old=observed(dashboard),popup=observed('about:blank');
 watch.track(old);
 assert.equal(watch.check(old,ok),false);
 assert.equal(watch.check(old,ok),false);
 assert.ok(loginUrl(new URL(yourplatform)));
 assert.ok(!appUrl(new URL('https://users.your-domain.example.com/')));
 watch.track(popup,true);
 popup.go(dashboard);
 assert.equal(watch.check(popup,ok),false);
 assert.equal(watch.check(popup,null),false);
 assert.equal(watch.check(popup,ok),false);
 assert.equal(watch.check(popup,ok),true);
});
test('MCP login resolves when SSO opens a new tab in the requested ELK space',async()=>{
 const events=[],p=page('https://hsc.your-domain.example.com/login',events),other=page('https://bms.your-domain.example.com/s/bms/app/discover',events);
 const pages=[p,other];p.context=()=>({pages:()=>pages});
 let tick=0;
 await loginTabs('elk',false,pages,m=>events.push(m),async()=>{
   if(++tick===3)pages.push(page(dashboard,events));
   assert.ok(tick<=4);
 },'https://hsc.your-domain.example.com/s/hsc');
 assert.equal(tick,4);
 assert.deepEqual(events,['reveal','front','hide']);
});
