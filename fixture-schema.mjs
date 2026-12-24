import {Client} from '@modelcontextprotocol/sdk/client/index.js';
import {StdioClientTransport} from '@modelcontextprotocol/sdk/client/stdio.js';
import {resolve} from 'node:path';
const [variant,scenario,run]=process.argv.slice(2);
const c=new Client({name:'F02 fixture',version:'1'});
await c.connect(new StdioClientTransport({command:process.execPath,args:[resolve('fixture-server.mjs'),variant,scenario,run],cwd:process.cwd()}));
try{for(const x of (await c.listTools()).tools)console.log(x.name,JSON.stringify(x.inputSchema))}finally{await c.close()}
