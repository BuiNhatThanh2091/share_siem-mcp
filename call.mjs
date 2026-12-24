import {Client} from '@modelcontextprotocol/sdk/client/index.js';
import {StdioClientTransport} from '@modelcontextprotocol/sdk/client/stdio.js';
import {readFileSync} from 'node:fs';
const client=new Client({name:'siem-check',version:'1'});
await client.connect(new StdioClientTransport({command:process.execPath,args:['src/server.mjs']}));
try {
 const name=process.argv[2];
 if(!name) console.log((await client.listTools()).tools.map(t=>t.name));
 else {
 const args=JSON.parse(readFileSync(0,'utf8').replace(/^\uFEFF/,''));
 const result=await client.callTool({name,arguments:args},undefined,{timeout:240000});
 console.log(result.content[0].text);
 if(result.isError)process.exitCode=1;
 }
} finally {await client.close()}
