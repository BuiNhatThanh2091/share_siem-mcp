import {createServer} from 'node:http';
import {AsyncLocalStorage} from 'node:async_hooks';
import {randomUUID,createHmac,timingSafeEqual} from 'node:crypto';
import {setTimeout as delay} from 'node:timers/promises';

const jobs = new Map();
const port=Number(process.env.SIEM_FIXTURE_BRIDGE_PORT||43149);
const clientId=randomUUID();
const challenges=new Map();
const pickupContext=new AsyncLocalStorage();
let lastExtensionPollAt=0;
export function isExtensionRecentlyActive(windowMs=5000){
 if(lastExtensionPollAt>0&&Date.now()-lastExtensionPollAt<windowMs)return true;
 for(const item of jobs.values())if(item.sent)return true;
 return false;
}
export function withExtensionPickupTimeout(pickupTimeoutMs,fn){
 return pickupContext.run(pickupTimeoutMs,fn);
}
function hasInFlightSentJob(){
 for(const item of jobs.values())if(item.sent)return true;
 return false;
}
function sign(...parts){
 return createHmac('sha256',process.env.SIEM_EXTENSION_TOKEN).update(JSON.stringify(['bridge-v1',...parts])).digest('hex');
}
function check(actual,expected){
 if(!/^[0-9a-f]{64}$/.test(actual)||!timingSafeEqual(Buffer.from(actual),Buffer.from(expected)))throw Error('EDGE_EXTENSION_OWNER_UNVERIFIED');
}
async function relay(command,options={}){
 const url='http://127.0.0.1:'+port;
 const nonce=randomUUID();
 const request=(path,body,ms)=>fetch(url+path,{method:'POST',body,redirect:'error',signal:AbortSignal.timeout(ms)});
 const hello=await request('/owner/'+nonce,undefined,3000).catch(()=>null);
 if(!hello?.ok)throw Error('EDGE_EXTENSION_BRIDGE_PORT_UNAVAILABLE');
 const {challenge,proof}=await hello.json();
 check(proof,sign('owner',nonce,challenge));
 const pickupTimeoutMs=options.pickupTimeoutMs??pickupContext.getStore();
 const data=JSON.stringify({clientId,command,...(Number.isFinite(pickupTimeoutMs)&&pickupTimeoutMs>0?{pickupTimeoutMs}:{})});
 let result;
 try{
  const reply=await request('/relay/'+challenge,JSON.stringify({data,proof:sign('request',challenge,data)}),105000);
  const packet=await reply.json();
  check(packet.proof,sign('reply',challenge,packet.data));
  result=JSON.parse(packet.data);
 }catch{throw Error('EDGE_EXTENSION_DISPATCH_UNCERTAIN')}
 if(result.error)throw Object.assign(Error(result.error),{details:result.diagnostic});
 return result.value;
}
async function peer(req,res){
 if(req.url.startsWith('/owner/')){
   for(const [key,expiry] of challenges)if(expiry<Date.now())challenges.delete(key);
   if(challenges.size>=128)return res.writeHead(429).end();
   const challenge=randomUUID();
   challenges.set(challenge,Date.now()+5000);
   return res.end(JSON.stringify({challenge,proof:sign('owner',req.url.slice(7),challenge)}));
 }
 const challenge=req.url.slice(7);
 if(!(challenges.get(challenge)>Date.now()))return res.writeHead(403).end();
 challenges.delete(challenge);
 let body='';
 for await(const chunk of req.setEncoding('utf8')){
   body+=chunk;
   if(body.length>8000000)return res.writeHead(413).end();
 }
 const packet=JSON.parse(body);
 check(packet.proof,sign('request',challenge,packet.data));
 const {clientId,command,pickupTimeoutMs}=JSON.parse(packet.data);
 const data=JSON.stringify(await dispatch(command,clientId,{pickupTimeoutMs}).then(value=>({value}),e=>({error:e.message,diagnostic:e.details})));
 res.end(JSON.stringify({data,proof:sign('reply',challenge,data)}));
}
let listening;

async function receive(req, res) {
  const token = process.env.SIEM_EXTENSION_TOKEN;
  if(req.method==='POST'&&/^\/(owner|relay)\/[0-9a-f-]{36}$/.test(req.url))return peer(req,res);
  if (req.method !== 'POST' || req.headers.authorization !== `Bearer ${token}`) {
    res.writeHead(403).end();
    return;
  }
  if (req.url === '/next') {
    lastExtensionPollAt = Date.now();
    const job = [...jobs.values()].find(item => !item.sent);
    if (!job) return res.writeHead(204).end();
    const c=job.command;
    if(c.operation==='elastic_api' && req.headers['x-siem-elastic-api']!=='1'){
      job.reject(Error('EDGE_EXTENSION_ELASTIC_API_RELOAD_REQUIRED'));
      return res.writeHead(409).end();
    }
    if((c.operation==='thehive_mutation'||c.operation==='hsp_case'&&c.action!=='preview')&&!['0.7.0','0.7.2'].includes(req.headers['x-siem-version'])){
      job.reject(Error('EDGE_EXTENSION_VERSION_REQUIRED'));
      return res.writeHead(409).end();
    }
    job.sent = true;
    job.cancelPickup?.();
    res.writeHead(200, {'Content-Type': 'application/json'}).end(JSON.stringify(job.command));
    return;
  }
  const job = jobs.get(req.url?.slice(8));
  if (!req.url?.startsWith('/result/') || !job?.sent) return res.writeHead(404).end();
  lastExtensionPollAt = Date.now();
  let body = '';
  for await (const chunk of req.setEncoding('utf8')) {
    body += chunk;
    if (body.length > 8_000_000) {
      job.reject(Error('EDGE_EXTENSION_RESULT_TOO_LARGE'));
      res.writeHead(413).end();
      return;
    }
  }
  let result;
  try{result=JSON.parse(body)}catch{job.reject(Error('EDGE_EXTENSION_MALFORMED_RESULT'));return res.writeHead(400).end()}
  if (result.ok) job.resolve(result.value);
  else job.reject(Object.assign(Error(/^[A-Z0-9_]+$/.test(result.error) ? result.error : 'EDGE_EXTENSION_REQUEST_FAILED'),
    {details:result.diagnostic}));
  res.writeHead(204).end();
}

export async function extensionCommand(command,options={}) {
  if (!/^[a-f0-9]{64}$/.test(process.env.SIEM_EXTENSION_TOKEN ?? '')) throw Error('EDGE_EXTENSION_PAIRING_REQUIRED');
  listening ??= new Promise((resolve, reject) => {
    const server = createServer((req, res) => receive(req, res).catch(() => res.writeHead(400).end()));
    server.once('error', e => e.code==='EADDRINUSE'?resolve(false):reject(Error('EDGE_EXTENSION_BRIDGE_PORT_UNAVAILABLE')));
    server.listen(port, '127.0.0.1', () => { server.unref(); resolve(true); });
  }).catch(error => { listening = undefined; throw error; });
  const pickupTimeoutMs=options.pickupTimeoutMs??pickupContext.getStore();
  if(!await listening){
    listening=undefined;
    if(process.env.SIEM_SHARED_BRIDGE==='0')throw Error('EDGE_EXTENSION_BRIDGE_PORT_UNAVAILABLE');
    return relay(command,{pickupTimeoutMs});
  }
  return dispatch(command,clientId,{pickupTimeoutMs});
}
async function dispatch(command,clientId,options={}){
  const id = randomUUID();
  const controller = new AbortController();
  const pickupMs=Number(options.pickupTimeoutMs);
  let pickupTimer;
  const cancelPickup=()=>{if(pickupTimer){clearTimeout(pickupTimer);pickupTimer=undefined;}};
  try {
    return await Promise.race([
      new Promise((resolve, reject) => {
        const entry={command: {...command, clientId, id}, resolve, reject, cancelPickup};
        jobs.set(id, entry);
        if(Number.isFinite(pickupMs)&&pickupMs>0&&!isExtensionRecentlyActive()){
          pickupTimer=setTimeout(()=>{
            pickupTimer=undefined;
            if(!entry.sent&&!hasInFlightSentJob()){
              jobs.delete(id);
              reject(Error('EDGE_EXTENSION_NOT_CONNECTED'));
            }
          },pickupMs);
          pickupTimer.unref?.();
        }
      }),
      delay(port===43149?100000:Number(process.env.SIEM_FIXTURE_TIMEOUT||100000), null, {signal:controller.signal, ref:false}).then(() => {
        throw Error(jobs.get(id)?.sent ? 'EDGE_EXTENSION_BRIDGE_RESULT_TIMEOUT' : 'EDGE_EXTENSION_NOT_CONNECTED');
      })
    ]);
  } finally {
    cancelPickup();
    controller.abort();
    jobs.delete(id);
  }
}
