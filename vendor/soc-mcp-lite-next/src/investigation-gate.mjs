const permits=new WeakSet();
export function permitInvestigatedFill(plan){permits.add(plan)}
export function verifyFillSource(c,plan){
 if(!Array.isArray(c.tags))throw Error('CASE_TAGS_UNVERIFIED');
 const internal=c.tags.some(t=>String(t).trim().toLowerCase()==='noibo');
 if(permits.has(plan)){
 if(internal||plan.action!=='FILL_ONLY'||c.description!==plan.descriptionBefore)throw Error('INVESTIGATION_SCOPE_CHANGED');
 permits.delete(plan);
 }else if(!internal)throw Error('REGULAR_CASE_USE_THEHIVE_INVESTIGATE');
}
