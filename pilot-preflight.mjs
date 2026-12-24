import {Client} from '@modelcontextprotocol/sdk/client/index.js';
import {StdioClientTransport} from '@modelcontextprotocol/sdk/client/stdio.js';
import {resolve} from 'node:path';
const run=process.argv[2],scenario=process.argv[3],variant=process.argv[4];
const client=new Client({name:'SOC fixture pilot',version:'1'});
await client.connect(new StdioClientTransport({command:process.execPath,args:[resolve('fixture-server.mjs'),variant,scenario,run],cwd:process.cwd()}));
try{const {tools}=await client.listTools();console.log(JSON.stringify({run,scenario,variant,tools:tools.map(t=>t.name),allowed:tools.length===1&&tools[0].name==='siem_mode_a'}))}finally{await client.close()}
