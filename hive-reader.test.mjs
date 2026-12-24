import test from 'node:test';
import assert from 'node:assert/strict';
import {withHiveReader} from './edge-extension/hiveReader.mjs';

test('TheHive ignores frozen and hanging tabs and reads once without activating any tab',async t=>{
  const reads=[];
  globalThis.chrome={scripting:{executeScript:async({target})=>{
    if(target.tabId===2)return new Promise(()=>{});
    return [{result:target.tabId===3}];
  }}};
  t.after(()=>delete globalThis.chrome);
  const result=await withHiveReader([{id:1,frozen:true},{id:2},{id:3}],tab=>reads.push(tab.id));
  assert.equal(result,1);
  assert.deepEqual(reads,[3]);
});
