import {DatabaseSync} from 'node:sqlite';
import {mkdirSync} from 'node:fs';
import {pathToFileURL,fileURLToPath} from 'node:url';
import {createHash,createCipheriv,createDecipheriv,randomBytes} from 'node:crypto';
import {protect,unprotect} from './session.mjs';

let db,key;
export const hash=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
function open(){
 if(key)return db;
 const dir=process.env.SIEM_TEST_JOURNAL?pathToFileURL(process.env.SIEM_TEST_JOURNAL+'/'):new URL('../data/',import.meta.url);
 mkdirSync(dir,{recursive:true});
 db=new DatabaseSync(fileURLToPath(new URL('investigations.sqlite',dir)));
 db.exec('PRAGMA busy_timeout=5000; CREATE TABLE IF NOT EXISTS journal (k TEXT PRIMARY KEY, v BLOB NOT NULL, updated INTEGER NOT NULL)');
 let row=db.prepare("SELECT v FROM journal WHERE k='key'").get();
 if(!row){
 db.prepare("INSERT OR IGNORE INTO journal VALUES ('key',?,?)").run(protect(randomBytes(32)),Date.now());
 row=db.prepare("SELECT v FROM journal WHERE k='key'").get();
 }
 key=unprotect(row.v);
 return db;
}
function scoped(name){
 return ['soc-v2',process.env.SIEM_ACCOUNT_SCOPE||process.env.USERNAME||'local',process.env.SIEM_EXTENSION_TOKEN||'',name];
}
export function save(name,value){
 if(value&&Array.isArray(name)&&['mode-a','siem-mode-a','case-session'].includes(name[0])){
   return atomic(()=>{
     const current=read(name);
     if((current?.revision??0)!==(value.revision??0))throw Error('STALE_REVISION_RELOAD');
     const revision=(value.revision??0)+1;
     put(name,{...value,revision,schemaVersion:2});
     value.revision=revision;
     return value;
   });
 }
 return put(name,value);
}
function put(name,value){
 const k=hash(scoped(name)),db=open(),iv=randomBytes(12);
 const c=createCipheriv('aes-256-gcm',key,iv);
 c.setAAD(Buffer.from(k));
 const body=Buffer.concat([c.update(JSON.stringify(value),'utf8'),c.final()]);
 db.prepare('INSERT OR REPLACE INTO journal VALUES(?,?,?)').run(k,Buffer.concat([iv,c.getAuthTag(),body]),Date.now());
 return value;
}
export function read(name){
 const k=hash(scoped(name)),row=open().prepare('SELECT v FROM journal WHERE k=?').get(k);
 if(!row)return null;
 const b=Buffer.from(row.v),c=createDecipheriv('aes-256-gcm',key,b.subarray(0,12));
 c.setAAD(Buffer.from(k));c.setAuthTag(b.subarray(12,28));
 const data=JSON.parse(Buffer.concat([c.update(b.subarray(28)),c.final()]).toString());
 if(data?.schemaVersion>2)throw Error('UNSUPPORTED_JOURNAL_SCHEMA');
 return data;
}
export function atomic(fn){
 const store=open();
 if(store.isTransaction)return fn();
 store.exec('BEGIN IMMEDIATE');
 try{const value=fn();store.exec('COMMIT');return value}
 catch(e){store.exec('ROLLBACK');throw e}
}
export const historyKey=(platform,tenant,id)=>['history',platform,tenant.trim().toLowerCase(),String(id).trim()];
export function lookup({platform,tenant,id}){
 return read(historyKey(platform,tenant,id))||{state:'NOT_INVESTIGATED',platform,tenant,id};
}
export function remember(platform,tenant,id,version,report){
 return save(historyKey(platform,tenant,id),{platform,tenant,id,version,report,recordedAt:Date.now()});
}
