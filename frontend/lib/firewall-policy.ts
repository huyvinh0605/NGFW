export interface Policy {
  source_port?:string; source_zone_net?:string; destination_zone_net?:string;
  id:string; name:string; priority:number; enabled:boolean; action:string;
  source_addresses?:string[]; destination_addresses?:string[];
  source_zones?:string[]; destination_zones?:string[]; services?:string[];
  security_profile_id?:string; applications?:string[]; scope?:string;
  log_start:boolean; log_end:boolean;
}
export const presets:Record<string,string> = {
  HTTP:'tcp:80', HTTPS:'tcp:443', 'HTTP,HTTPS':'tcp:80,tcp:443', SSH:'tcp:22',
  DNS:'udp:53,tcp:53', FTP:'tcp:21', SMTP:'tcp:25', NTP:'udp:123', SNMP:'udp:161',
  Telnet:'tcp:23', POP3:'tcp:110', IMAP:'tcp:143', RDP:'tcp:3389', VNC:'tcp:5900',
  OpenVPN:'udp:1194', DHCP:'udp:67-68'
};
const list=(items?:string[])=>items?.join(',') || 'any';
export function present(p:Policy) {
  return {sourcePort:p.source_port||"",sourceNet:p.source_zone_net||"",destinationNet:p.destination_zone_net||"",id:p.id,name:p.name,priority:p.priority,source:list(p.source_addresses),
    destination:list(p.destination_addresses),service:list(p.services),action:p.action==='ALLOW'?'allow':p.action==='DROP'?'deny':p.action.toLowerCase(),
    status:p.enabled?'enabled':'disabled',schedule:'Always',sourceZones:list(p.source_zones),
    destinationZones:list(p.destination_zones),description:[p.security_profile_id,p.applications?.join(', ')].filter(Boolean).join(' · ')};
}
export type FirewallRule=ReturnType<typeof present> & {mode?:string};
export type Snapshot={availableModes?:string[];profileModes?:Record<string,string>;rules:FirewallRule[];policies:Policy[];revision:string;zones:string[];zoneNames?:Record<string,string>;networks?:Record<string,string[]>;sourcePorts?:boolean};
function split(value:string) {
  if(typeof value!=='string') throw Error('Thiếu điều kiện của luật.');
  if(value.trim().toLowerCase()==='any') return [];
  const items=value.split(',').map(x=>x.trim());
  if(items.some(x=>!x||x.toLowerCase()==='any')) throw Error('Nhập danh sách hợp lệ hoặc any.');
  return items;
}
type Change={op:string;target?:string;id:string;rule:FirewallRule;policies:Policy[]};
export function applyChange(current:Policy[],edit:Change):Policy[] {
  const old=current.find(p=>p.id===edit.id);
  if(edit.op==='import'){
    const items=edit.policies;
    if(!Array.isArray(items)||!items.length||items.some(p=>!p||typeof p.id!=='string'||!p.id ||
      typeof p.name!=='string'||typeof p.enabled!=='boolean'||!Number.isSafeInteger(p.priority)||
      typeof p.action!=='string'||typeof p.log_start!=='boolean'||typeof p.log_end!=='boolean'||
      Object.keys(p).some(k=>!['id','name','priority','source_port','source_zone_net','destination_zone_net','source_zones','destination_zones','source_addresses','destination_addresses','services','applications','application_match_mode','security_profile_id','minimum_risk','maximum_risk','action','scope','log_start','log_end','enabled'].includes(k))))
      throw Error('Cần tệp JSON chính sách ENEL đầy đủ.');
    return items;
  }
  if(edit.op!=='add'&&!old) throw Error('Không tìm thấy luật.');
  if(edit.op==="move"){
    // Reassign existing priority slots, preserving gaps and all other policy fields.
    const ordered=[...current].sort((a,b)=>a.priority-b.priority);
    const slots=ordered.map(p=>p.priority);
    const to=ordered.findIndex(p=>p.id===edit.target);
    if(to<0||!old||new Set(slots).size!==slots.length||!slots.every(Number.isSafeInteger))
      throw Error("Invalid rule order. Reload Candidate.");
    if(old.id===edit.target)return current;
    ordered.splice(ordered.indexOf(old),1);
    ordered.splice(to,0,old);
    return ordered.map((p,i)=>p.priority===slots[i]?p:{...p,priority:slots[i]});
  }
  if(edit.op==='delete') return current.filter(p=>p!==old);
  if(edit.op==='toggle') return current.map(p=>p===old?{...p,enabled:!p.enabled}:p);
  if(!['add','edit'].includes(edit.op)) throw Error('Thao tác không hợp lệ.');
  const r=edit.rule;
  const priority=edit.op==="edit"?old!.priority:current.reduce((max,p)=>Math.max(max,p.priority),0)+1;
  if(!r.name?.trim()||!Number.isSafeInteger(priority)||priority<0||
     !['allow','deny','reject'].includes(r.action)||!['enabled','disabled'].includes(r.status)||r.schedule!=='Always')
    throw Error('Kiểm tra tên, ưu tiên, hành động và trạng thái.');
  const base=edit.op==='edit'?old:undefined;
  const policy:Policy={
    ...(base ?? {id:'enel-'+crypto.randomUUID(),scope:'SESSION',log_start:false,log_end:false}),
    name:r.name.trim(),priority,enabled:r.status==='enabled',
    action:r.action==='deny'?'DROP':r.action.toUpperCase(),
    source_port:r.sourcePort||undefined,source_zone_net:r.sourceNet||undefined,destination_zone_net:r.destinationNet||undefined,
    source_zones:split(r.sourceZones),destination_zones:split(r.destinationZones),
    source_addresses:split(r.source),destination_addresses:split(r.destination),services:split(r.service)
  };
  return base?current.map(p=>p===base?policy:p):[...current,policy];
}
