// ECS presets. Use requiredFields for local projections (QRadar and XQL aliases).
const auth=['event.outcome','user.name','source.ip','host.name'];
export const profiles={
 auth,rdp:[...auth,'winlog.event_data.LogonType'],
 process:['process.executable','process.parent.executable','process.command_line','user.name','host.name','@timestamp'],
 network:['source.ip','destination.ip','destination.port','network.protocol','event.action']
};
export function requirements(a){
 return [...new Set([...(profiles[a.behaviorProfile]??[]),...(a.requiredFields??[])])];
}
