import { NextRequest } from "next/server";
import { legacySessionPage } from "@/lib/session-compat";
import { visibleSessions } from "@/lib/visible-sessions";
import { readSentinel, sentinelReply } from "@/lib/sentinel-server";
import { sessionStates } from "@/lib/traffic";

export const dynamic = "force-dynamic";

export async function GET(request: NextRequest) {
  const query = request.nextUrl.searchParams;
  const state = query.get("state");
  const protocol = query.get("protocol");
  const direction = query.get("connection_type");
  const page = query.get("page") ?? "1";
  if (
    (state !== null && !sessionStates.some((value) => value === state)) ||
    (protocol !== null &&
      (!/^[1-9]\d{0,2}$/.test(protocol) || Number(protocol) > 255)) ||
    (direction !== null && !["FORWARD", "IN", "OUT"].includes(direction)) ||
    !/^[1-9]\d{0,5}$/.test(page)
  ) {
    return sentinelReply({ error: "Bộ lọc phiên không hợp lệ." }, 400);
  }
  const upstream = new URLSearchParams({ page, page_size: "50" });
  if (state) upstream.set("state", state);
  if (protocol) upstream.set("protocol", protocol);
  if (direction) upstream.set("connection_type", direction);
  const view = query.get("view") ?? "flows";
  const group = query.get("group_id");
  if ((view !== "groups" && view !== "flows") || (group !== null &&
      (view !== "flows" || !/^[A-Za-z0-9_-]{1,2048}$/.test(group)))) {
    return sentinelReply({error:"Invalid session view"}, 400);
  }
  const params = new URLSearchParams(upstream);
  params.set("view",view);
  if (group) params.set("group_id",group);
  const response = await readSentinel(request, "/api/v1/sessions?" + params);
  if (!response.ok) return response;
  const body = await response.json();
  if (body.data?.view === view) return sentinelReply(body);
  // A legacy API ignores the view parameter. Never return unrelated sessions as members.
  if (group && !group.startsWith("legacy_")) return sentinelReply({error:"Engine chưa hỗ trợ nhóm phiên."}, 409);
  const result = await visibleSessions(request, upstream);
  if (result.error) return result.error;
  return sentinelReply({
    success: true,
    data: legacySessionPage(result.items, result.sampled, Number(page), view, group),
  });
}
