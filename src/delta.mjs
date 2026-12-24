import {hash} from './journal.mjs';

export function delta(before,after){
 function index(rows){
   const result=new Map();
   for(const row of rows){
     const id=row.id??row.issueId;
     if(!id||result.has(id))throw Error('ID_SET_INVALID');
     result.set(id,row);
   }
   return result;
 }
 const old=index(before),current=index(after);
 const added=[],changed=[],removed=[],affected=[],unknown=[],deps=new Set();
 const keys=r=>[r?.clusterId,r?.verification?.chainId,r?.behaviorId].filter(Boolean);
 const touch=r=>keys(r).forEach(k=>deps.add(k));
 const version=r=>hash([r.rule,r.version,r.verification?.ref,r.verification?.parts,r.verification?.comparisonGap,r.verification?.partial]);
 for(const [id,r] of current){
   const prev=old.get(id);
   if(!prev)added.push(id);
   else if(!r.version||!prev.version||!r.verification?.linked||!prev.verification?.linked)unknown.push(id);
   else if(version(prev)!==version(r))changed.push(id);
   else continue;
   touch(prev);touch(r);
 }
 for(const [id,r] of old)if(!current.has(id)){removed.push(id);touch(r)}
 const direct=new Set([...added,...changed,...unknown]);
 for(const [id,r] of current)if(!direct.has(id)&&[...keys(r),...keys(old.get(id))].some(k=>deps.has(k)))affected.push(id);
 return {total:current.size,added,changed,removed,unknown,affected};
}
