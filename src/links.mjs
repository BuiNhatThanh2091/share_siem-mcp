// A TheHive Reference is not necessarily a native SIEM ID.
export function caseLinks({customer,caseId,alerts,spaces,browserSource}){
 const name=customer.trim().toLowerCase();
 const matches=spaces.filter(url=>new URL(url).pathname==='/s/'+name||url==='https://'+name+'.your-domain.example.com');
 return alerts.map(({alertId,source,title,type})=>{
 const id=String(alertId);
 const evidence=String(source)+' '+String(title);
 const args={workloadId:'thehive-'+name+'-'+caseId,id};
 let platform=null;
 if(/crowdstrike|falcon|:ind:|:ldt:/i.test([source,title,type,id].join(' '))){
   return {reference:id,platform:'crowdstrike',state:'CANDIDATE',tool:'thehive_investigate',customer:name};
 }
 if(name==='ocb'&&/^\d+$/.test(id)&&/\bxsiam\b|\bcortex xdr\b/i.test(evidence))platform='xsiam';
 if((name==='aeon'||(name==='vdsc'&&browserSource==='edge_extension'))&&/^\d+$/.test(id)&&/\bqradar\b/i.test(evidence))platform='qradar';
 if(/^[a-f0-9]{64}$/i.test(id)&&(/\belastic(?:search)?\b|\belk\b/i.test(evidence)||['threshold','eql','query','esql','new_terms','indicator_match'].includes(type))){
 if(matches.length!==1)return {reference:id,platform:'elastic',state:matches.length?'AMBIGUOUS_SPACE':'MATCHING_SPACE_REQUIRED',customer:name};
 platform='elastic';
 args.spaceUrl=matches[0];
 }
 if(browserSource==='edge_extension'&&['elastic','qradar'].includes(platform)){
 args.browserSource=browserSource;
 if(platform==='qradar')args.qradarOrigin='https://qradar-'+name+'.your-domain.example.com';
 }
 if(!platform)return {reference:id,state:'UNVERIFIED_REFERENCE'};
 return {reference:id,state:'CANDIDATE',tool:'siem_trace',args:{...args,platform}};
 });
}
