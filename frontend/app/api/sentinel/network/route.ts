import { NextRequest } from 'next/server';
import { sentinelReply } from '@/lib/sentinel-server';
export const dynamic = 'force-dynamic';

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
  try {
    const kind = req.nextUrl.searchParams.get("kind");
    if ((write || kind !== "inventory") && kind !== "interfaces" && kind !== "zones" && kind !== "routes") return sentinelReply({error:"Unknown collection"},400);
    const inventory = (source: { zones: unknown[], interfaces: unknown[] }, revision: string, applyAvailable: boolean) => {
      return sentinelReply({
        zones: { rows: source.zones ?? [], revision, applyAvailable },
        interfaces: { rows: source.interfaces ?? [], revision, applyAvailable }
      });
    }
    const change = write ? await req.json() : undefined;
    if (write && (!Array.isArray(change.rows) || typeof change.revision !== "string"))
      return sentinelReply({error:"Invalid collection"},400);
    // The Engine snapshots empty address slices as null before checking the config digest.
    if (write && kind === "interfaces") {
      for (const row of change.rows) {
        for (const key of ["ipv4_addresses", "ipv6_addresses"]) {
          if (Array.isArray(row?.[key]) && row[key].length === 0) row[key] = null;
        }
      }
    }
    if (write) headers.set("content-type","application/json");
    const response = await fetch(new URL("/api/v1/network/apply",base),{
      headers, method:write?"POST":"GET", cache:"no-store", redirect:"error",
      signal:write ? AbortSignal.timeout(90000) : AbortSignal.any([req.signal, AbortSignal.timeout(12000)]),
      body:write?JSON.stringify({revision:change.revision,[kind]:change.rows,detach_admission_zone:change.detachZone}):undefined
    });
    if (!write && response.status === 404) {
      const legacy = await fetch(new URL("/api/v1/config",base),{
        headers, cache:"no-store", redirect:"error", signal:AbortSignal.timeout(12000)
      });
      const snapshot = (await legacy.json()).data;
      if (legacy.ok && snapshot?.running && kind === "inventory")
        return inventory(snapshot.running, String(snapshot.version.version), false);
      if (legacy.ok && snapshot?.running)
        return sentinelReply({applyAvailable:false,rows:snapshot.running[kind]??[],revision:String(snapshot.version?.version)});
    }
    if (response.status === 404) return sentinelReply({error:"NGFW is missing the network apply API. Configuration was not changed."},503);
    const result = await response.json();
    if (!response.ok || !result.success)
      return sentinelReply({code:result.error?.code,detachZone:result.error?.detach_zone,error:result.error?.message ?? ("Network apply API unavailable (HTTP "+response.status+")")},response.ok?502:response.status);
    if (!write && kind === "inventory") return inventory(result, result.revision, true);
    if (!write && kind === "routes" && !("routes" in result)) {
      const legacy = await fetch(new URL("/api/v1/config",base),{headers,cache:"no-store",redirect:"error"});
      if (!legacy.ok) return sentinelReply({error:"Cannot read routes"},502);
      const {data}=await legacy.json();
      return sentinelReply({rows:data.running.routes??[],interfaces:data.running.interfaces,revision:String(data.version.version),applyAvailable:false});
    }
    return sentinelReply(write?{success:true}:{probes:kind==="routes"?result.route_probes:undefined,interfaces:kind==="routes"?result.interfaces:undefined,rows:result[kind]??[],revision:result.revision});
  } catch {
    return sentinelReply({error:write?"Could not confirm apply. Reload before retrying.":"Cannot read Running configuration."},502);
  }
}
export const GET = rules;
export const POST = rules;
