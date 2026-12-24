// Anchor on the first event, independent of wall clock bucket boundaries.
export function timeGroups(rows,time,minutes) {
  const groups=[];
  let group,start;
  const order=row=>Number.isFinite(time(row))?time(row):Infinity;
  for(const row of [...rows].sort((a,b)=>order(a)-order(b))){
    const t=time(row);
    if(!Number.isFinite(t)){groups.push([row]);continue;}
    if(!group || t-start>minutes*60000){
      start=t;
      group=[];
      groups.push(group);
    }
    group.push(row);
  }
  return groups;
}
