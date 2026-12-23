import { NextRequest } from "next/server";
import { readSentinel, sentinelReply } from "@/lib/sentinel-server";
import { visibleSessions } from "@/lib/visible-sessions";

export const dynamic = "force-dynamic";

export async function GET(request: NextRequest) {
  if (request.nextUrl.searchParams.get('fields') === 'nics') {
    const response = await readSentinel(request, '/api/v1/dashboard');
    if (!response.ok) return response;
    const {data} = await response.json();
    const interfaces: {name:string}[] = data?.resources?.interfaces;
    if (!Array.isArray(interfaces)) return sentinelReply({error:'NIC inventory unavailable'}, 503);
    return sentinelReply({success:true, data:interfaces.map(i=>i.name).filter(name=>name!=='lo')});
  }
  const sessionDeadline = AbortSignal.timeout(1500);
  const [response, summary] = await Promise.all([
    readSentinel(request, "/api/v1/dashboard"),
    readSentinel(request, "/api/v1/sessions?view=counts&page_size=1", sessionDeadline),
  ]);
  if (!response.ok) return response;
  const body = await response.json();
  const data = body.data;
  const page = summary.ok ? (await summary.json()).data : null;
  if (page?.view === "counts" || !summary.ok) {
    if (data?.counters) {
      const active = page?.counts?.active_connections ?? null;
      data.counters.active_connections = active;
      data.counters.allowed_connections = page && page.generation === data.runtime_health?.generation
        ? page.counts?.allowed_connections ?? null : null;
      data.counters.scope = "Transit + Management";
      if (data.m2?.store) data.m2.store.active = active;
    }
    return sentinelReply(body);
  }
  // Older Engines have no counts view.
  const [transit, management] = await Promise.all([
    visibleSessions(request, new URLSearchParams({ connection_type: "FORWARD" }), sessionDeadline),
    visibleSessions(request, new URLSearchParams({
      connection_type: "IN",
      source_zone: "mgmt",
      destination_zone: "local",
    }), sessionDeadline),
  ]);
  const sessions = transit.items && management.items
    ? Array.from(new Map(
        [...transit.items, ...management.items].map(session => [session.session_id, session]),
      ).values())
    : null;
  if (data?.counters) {
    const count = sessions?.length ?? null;
    data.counters.active_connections = count;
    data.counters.allowed_connections =
      sessions?.filter(
        (s) =>
          s.effective_decision === "ALLOW" &&
          !s.revoked &&
          !s.invalidated_at &&
          s.decision_generation === data.runtime_health?.generation,
      ).length ?? null;
    data.counters.scope = "Transit + Management";
    if (data.m2?.store) data.m2.store.active = count;
  }
  return sentinelReply(body);
}
