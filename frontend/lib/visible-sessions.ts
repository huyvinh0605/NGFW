import type { NextRequest } from "next/server";
import { readSentinel, sentinelReply } from "./sentinel-server";
import type { EngineSession, SessionPage } from "./traffic";

type Session = EngineSession & {
  decision_generation?: number;
  revoked?: boolean;
  invalidated_at?: string;
};
function ipv4(value: string) {
  return value.split(".").reduce((n, x) => n * 256 + Number(x), 0);
}

export async function visibleSessions(
  request: NextRequest,
  query = new URLSearchParams(),
  deadline?: AbortSignal,
) {
  const rows = new Map<string, Session>();
  let sampled = "";
  const params = new URLSearchParams(query);
  params.set("page_size", "500");
  const direction = params.get("connection_type");
  for (let page = 1; page <= 100; page++) {
    params.set("page", String(page));
    const response = await readSentinel(request, "/api/v1/sessions?" + params, deadline);
    if (!response.ok) return { error: response };
    const data: SessionPage = (await response.json()).data;
    sampled = data.snapshot_time;
    for (const s of data.items ?? []) {
      if (
        direction ? s.connection_type === direction : s.connection_type === "FORWARD" ||
        (s.connection_type === "IN" &&
          s.source_zone === "mgmt" &&
          s.destination_zone === "local")
      )
        rows.set(s.session_id, s);
    }
    if (!data.has_more) break;
    if (page === 100) return { error: sentinelReply({ error: "Incomplete session snapshot" }, 503) };
  }
  const broadcasts = new Set<number>([4294967295]);
  if (
    Array.from(rows.values()).some(
      (s) =>
        s.protocol === 17 &&
        (s.source_zone === s.destination_zone ||
          s.original_tuple.dst_port === 138),
    )
  ) {
    const config = await readSentinel(request, "/api/v1/config/candidate", deadline);
    if (!config.ok) return { error: config };
    const running = (await config.json()).data.running;
    for (const iface of running.interfaces ?? []) {
      for (const cidr of iface.ipv4_addresses ?? []) {
        const [ip, bits] = cidr.split("/");
        if (Number(bits) <= 30)
          broadcasts.add((ipv4(ip) | (2 ** (32 - Number(bits)) - 1)) >>> 0);
      }
    }
  }
  const items = Array.from(rows.values()).filter(
    (s) => !broadcasts.has(ipv4(s.original_tuple.dst_ip)),
  );
  return { items, sampled };
}

