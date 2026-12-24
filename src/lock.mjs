import {createServer} from 'node:net';
import {userInfo,tmpdir} from 'node:os';
import {join} from 'node:path';
import {hash} from './journal.mjs';

// Kernel releases the Windows pipe when its owner exits, including after a crash.
export async function acquire(resource){
 const id='siem-'+hash([userInfo().username,resource]).slice(0,32);
 const path=process.platform==='win32'?'\\\\.\\pipe\\'+id:join(tmpdir(),id);
 const server=createServer(socket=>socket.destroy());
 await new Promise((resolve,reject)=>{
  server.once('error',()=>reject(Error('RESOURCE_BUSY_RELOAD_STATUS')));
  server.listen(path,resolve);
 });
 server.unref();
 return ()=>server.close();
}
export async function exclusive(resource,run){
 const release=await acquire(resource);
 try{return await run()}finally{release()}
}
