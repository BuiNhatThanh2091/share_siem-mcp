// Keep old all-or-nothing validation unless the caller opted into guided results.
// Storage, decryption and unexpected errors must abort the entire transaction.
export function validateBatch(a,field,validate){
 const findings=a.findings;
 if(!findings?.length)throw Error('FINDINGS_REQUIRED');
 if(new Set(findings.map(f=>f[field])).size!==findings.length)throw Error('DUPLICATE_FINDING');
 const valid=[],rejected=[];
 for(const f of findings){
   try{valid.push(validate(f))}
   catch(e){
     const code=e.message.split(' ')[0];
     if(a.responseProfile!=='guided'||!/^(?:GAP_REQUIRED|ID_EVIDENCE_REQUIRED|MISSING_[A-Z_]+|OBSERVATION_NOT_FOUND|INDIVIDUAL_REASON_REQUIRED|DANGER_TRACE_INCOMPLETE|DEEP_OBSERVATION_REQUIRED|POSITIVE_BENIGN_EVIDENCE_REQUIRED|UNKNOWN_ID|TRACE_PENDING|ALREADY_RECORDED|ISSUE_UNKNOWN_OR_ALREADY_RECORDED|WAIT_FOR_VERIFICATION|ISSUE_ROW_UNVERIFIED)$/.test(code))throw e;
     rejected.push({[field]:f[field],code});
   }
 }
 return {valid,rejected};
}
