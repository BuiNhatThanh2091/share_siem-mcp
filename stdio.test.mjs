import test from 'node:test';
import assert from 'node:assert/strict';
import {Client} from '@modelcontextprotocol/sdk/client/index.js';
import {StdioClientTransport} from '@modelcontextprotocol/sdk/client/stdio.js';
test('stdio tool contract and invalid inputs without network',async()=>{
 const client=new Client({name:'contract',version:'1'});
 await client.connect(new StdioClientTransport({command:process.execPath,args:['src/server.mjs']}));
 try{
 const {tools}=await client.listTools();
 assert.equal(tools.find(t=>t.name==='soc_hsp_case')?.inputSchema.properties.browserSource.const,'edge_extension');
 for(const tool of tools){
   if(tool.name==='soc_hsp_case')continue;
   if(/^(elastic_|siem_(elastic|qradar|trace|mode_a)|xsiam_|thehive_|soc_thehive_|soc_hsp_|session_status)/.test(tool.name)){
     assert.deepEqual(tool.inputSchema.properties.browserSource?.enum,['cdp','edge_extension'],tool.name);
   }
 }
 assert.match(client.getInstructions(),/trace for each Reference/);
 const guide=await client.callTool({name:'thehive_investigate',arguments:{step:'guide'}});
 assert.match(JSON.parse(guide.content[0].text).guide,/CID/);
 for(const name of ['thehive_investigate','soc_cs_status','elastic_spaces','elastic_kql','elastic_esql','session_status','browser_show','browser_hide','xsiam_issues','xsiam_xql','xsiam_agentic','qradar_aql','elastic_discover','thehive_noibo','thehive_close_only','thehive_fill_close']){
 assert.ok(tools.some(t=>t.name===name),name);
 }
 for(const [name,args] of [
 ['siem_xsiam',{operation:'run_xql_api',allowXqlApi:true}],
 ['thehive_close_only',{caseId:1}],
 ['qradar_aql',{id:1,start:'bad',stop:'bad'}],
 ['xsiam_xql',{query:'dataset = xdr_data'}]
 ])assert.equal((await client.callTool({name,arguments:args})).isError,true);
 }finally{await client.close()}
});



