import { NextRequest } from 'next/server';
import { sentinelReply } from '@/lib/sentinel-server';
import { applyChange, present, Policy } from '@/lib/firewall-policy';

export const dynamic = 'force-dynamic';

type Profile = {
  id:string;
  inspection?: {mode:string};
  tls_mode:string;
  request_gate?: {enabled:boolean;web_profile_id?:string;inbound_server_name?:string};
};

function profileMode(profile:Profile) {
  if(profile.request_gate?.enabled) {
    return profile.request_gate.web_profile_id && profile.tls_mode==="DECRYPT" &&
      !profile.request_gate.inbound_server_name ? "WAF" : "Custom";
  }
  const mode=profile.inspection?.mode;
  return mode==="IDS"||mode==="IPS" ? mode : "Custom";
}

async function rules(req: NextRequest) {
  const host = req.headers.get('host') || '';
  const write = req.method === 'POST';
  if (!/^(localhost|127\.0\.0\.1)(:\d+)?$/.test(host) ||
      req.headers.get('sec-fetch-site') === 'cross-site' ||
      (write && (req.headers.get('origin') !== req.nextUrl.protocol+'//'+host ||
        req.headers.get('content-type')?.split(';')[0] !== 'application/json'))) {
    return sentinelReply({error:'Yêu cầu phải xuất phát từ ENEL.'},403);
  }
  const credential = process.env.ENEL_NGFW_DASHBOARD_CREDENTIAL;
  if (!credential) return sentinelReply({error:'Chưa kết nối NGFW.'},503);
  const base = process.env.NGFW_API_URL || 'http://192.168.100.1:8080';
  const headers = new Headers({Authorization:'Bearer '+credential});
  const call = (path:string, body?:string) => fetch(new URL('/api/v1/'+path,base),{
    headers, method:body===undefined?'GET':'PUT', body, cache:'no-store',
    signal:write ? AbortSignal.timeout(12000) : AbortSignal.any([req.signal,AbortSignal.timeout(12000)]),redirect:'error'
  });
  try {
    const [response, capabilities] = await Promise.all([call("config"), call("policies")]);
    if (!response.ok) return sentinelReply({error:"Cannot read Running configuration"},response.status);
    const snapshot=(await response.json()).data;
    type Running = {
      policies?: Policy[]; security_profiles?: Profile[];
      zones?: {id:string;name:string}[];
      interfaces?: {zone_id:string;ipv4_addresses?:string[]}[];
    };
    const payload={source_ports:capabilities.ok && (await capabilities.json()).source_ports===true};
    const presentSnapshot = (running:Running, revision:string) => {
      const policies = running.policies ?? [];
      const profiles = running.security_profiles ?? [];
      const modes=new Map(profiles.map(p=>[p.id,profileMode(p)]));
      const availableModes=Array.from(new Set(modes.values()));

      const zoneRows: {id:string;name:string}[] = running.zones??[];
      const ids=zoneRows.map(z=>z.id);
      const zoneNames=Object.fromEntries(zoneRows.map(z=>[z.id,z.name]));
      const networks:Record<string,string[]>=Object.create(null);
          for (const iface of running.interfaces ?? []) {
            if (!ids.includes(iface.zone_id)) continue;
            for (const entry of iface.ipv4_addresses ?? []) {
              const [ip,bits] = entry.split('/');
              const octets = ip.split('.');
              if (!/^([0-9]|[12][0-9]|3[0-2])$/.test(bits) || octets.length!==4 ||
                  octets.some((v:string)=>!/^\d{1,3}$/.test(v)||Number(v)>255)) continue;
              const subnet = octets.map((v:string,i:number)=>Number(v)&(255<<Math.min(8,Math.max(0,8*(i+1)-Number(bits))))).join('.')+'/'+bits;
              const group = networks[iface.zone_id] ??= [];
              if(!group.includes(subnet)) group.push(subnet);
            }
          }
      return {availableModes,profileModes:Object.fromEntries(modes),networks,sourcePorts:payload.source_ports===true,revision,zoneNames,zones:ids,rules:policies.map(p=>({...present(p),mode:p.security_profile_id?modes.get(p.security_profile_id)??"Custom":"None"})).sort((a,b)=>a.priority-b.priority),policies};
    }

    const revision=String(snapshot.version.version);
    if (!write) return sentinelReply(presentSnapshot(snapshot.running, revision));
    const policies:Policy[]=snapshot.running.policies??[];
    const profiles:Profile[]=snapshot.running.security_profiles??[];
    const modes=new Map(profiles.map(p=>[p.id,profileMode(p)]));
    const raw = await req.text();
    if (raw.length>2*1024*1024) return sentinelReply({error:'Tệp quá lớn.'},413);
    let next:Policy[];
    try {
      const edit = JSON.parse(raw);
      if (edit.revision !== revision) return sentinelReply({error:'Running đã thay đổi. Tải lại trước khi sửa.'},409);
      next = applyChange(policies,edit);
      if(edit.op==="add"||edit.op==="edit"){
        const policy=edit.op==="add"?next[next.length-1]:next.find(p=>p.id===edit.id)!;
        const current=policy.security_profile_id?modes.get(policy.security_profile_id)??"Custom":"None";
        const selected=edit.rule.mode??current;
        if(selected==="None") delete policy.security_profile_id;
        else {
          if(selected!==current){
            if(policy.action!=="ALLOW") throw Error("Only Allow rules support inspection.");
            const candidates=profiles.filter(p=>profileMode(p)===selected);
            const profile=candidates.find(p=>p.id==="wi-live-web")??candidates[0];
            if(!profile||selected==="Custom")throw Error("Inspection mode unavailable.");
            policy.security_profile_id=profile.id;
          }
          if(selected==="WAF"&&policy.services?.some(v=>!["tcp:80","tcp:443"].includes(v)))
            throw Error("Select TCP 80 and/or TCP 443 for WAF.");
        }
      }
      if(!payload.source_ports && next.some(p=>p.source_port||p.source_zone_net||p.destination_zone_net))
        throw Error('Update NGFW Engine and API before saving extended selectors.');
    } catch(e) {return sentinelReply({error:e instanceof Error?e.message:'Dữ liệu không hợp lệ.'},400)}
    headers.set("content-type","application/json");
    const saved=await fetch(new URL("/api/v1/network/apply",base),{
      method:"POST",headers,body:JSON.stringify({revision,policies:next}),
      cache:"no-store",redirect:"error",signal:AbortSignal.timeout(90000)
    });
    const result=await saved.json();
    if (!saved.ok || !result.success) {
      const err=result.error;
      return sentinelReply({code:err?.code,error:err?.details?.join?.(' · ') || err?.message || err?.code || 'NGFW từ chối thay đổi.'},saved.ok?502:saved.status);
    }
    // Read the authoritative revision after the commit. Reuse capabilities for this operation.
    try {
      const confirmed = await call("config");
      if (confirmed.ok) {
        const {data} = await confirmed.json();
        return sentinelReply({success:true, snapshot:presentSnapshot(data.running, String(data.version.version))});
      }
    } catch {
      // The commit succeeded. Let the client retry only the read.
    }
    return sentinelReply({success:true});
  } catch {return sentinelReply({error:write?'Chưa xác nhận được kết quả ghi. Tải lại Running trước khi thử lại.':'Không đọc được API NGFW.'},502)}
}
export const GET = rules;
export const POST = rules;
