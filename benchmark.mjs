import {Client} from '@modelcontextprotocol/sdk/client/index.js';
import {StdioClientTransport} from '@modelcontextprotocol/sdk/client/stdio.js';
import {resolve} from 'node:path';
import {createHash} from 'node:crypto';
const digest=x=>createHash('sha256').update(x).digest('hex');
for(const [variant,cwd] of [['A',resolve(process.argv[2]||'../siem-baseline-00')],['B',process.cwd()]]){
 const client=new Client({name:'offline-fixture',version:'1'});
 await client.connect(new StdioClientTransport({command:process.execPath,args:['src/server.mjs'],cwd}));
 try{
  const catalog=JSON.stringify(await client.listTools());
  const instructions=client.getInstructions();
  const calls=[];
  for(const mode of ['A','B','C','general']){
   for(const stage of ['start','resume']){
    const start=performance.now();
    const result=await client.callTool({name:'soc_guide',arguments:variant==='A'?{mode}:{mode,stage,responseProfile:'guided'}});
    if(result.isError)throw Error('GUIDE_FAILED');
    const text=result.content[0].text;
    if(!JSON.parse(text).prompt)throw Error('GUIDE_EMPTY');
    calls.push({mode,stage,bytes:Buffer.byteLength(text),ms:+(performance.now()-start).toFixed(2),digest:digest(text)});
   }
  }
  console.log(JSON.stringify({variant,server:client.getServerVersion(),catalog:digest(catalog),catalogBytes:Buffer.byteLength(catalog),instructions:digest(instructions),instructionBytes:Buffer.byteLength(instructions),total:calls.reduce((s,c)=>s+c.bytes,0),calls}));
 }finally{await client.close()}
}
