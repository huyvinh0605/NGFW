import { api, APIError } from "../api";

export const routingStatusViews = {
  "ospf-neighbors": "OSPF neighbors", "ospf-interfaces": "OSPF interfaces", "bgp-neighbors": "BGP neighbors",
  bfd: "BFD peers", routes: "Routing table", "bgp-accepted": "BGP accepted", "bgp-advertised": "BGP advertised", "bgp-received": "BGP received",
} as const;
export type RoutingView = keyof typeof routingStatusViews;
export type DeliveryView = "services" | "backends" | "servers" | "groups";
export type RoutingRecord = { id: string; generation: number; observed_at: string; stale: boolean; reason: string } & Record<string, unknown>;
export type WANPathRecord = RoutingRecord & {
  interface_id: string; neighbor_id: string; bgp_state: string; bfd_state: string; probe_state: string;
  probe_reason: string; selected: boolean; selection_known: boolean; selected_prefixes: string[]; last_transition: string;
};
export type RoutingStatusItem = { kind: string; ospf_neighbor?: RoutingRecord; ospf_interface?: RoutingRecord; bgp_neighbor?: RoutingRecord; bfd_peer?: RoutingRecord; route?: RoutingRecord; wan_path?: WANPathRecord; lb_service?: RoutingRecord; lb_backend?: RoutingRecord; lb_server?: RoutingRecord; vrrp_group?: RoutingRecord };
export type RoutingStatusPage = {
  schema: number; subsystem: string; generation: number; snapshot_id: string; snapshot_time: string;
  status: { configured: boolean; reachable: boolean; applied: boolean; operational: boolean; state: string; reason_code: string };
  items: RoutingStatusItem[]; next_cursor?: string; has_more: boolean; truncated: boolean;
};
export const peerRoutingView = (view: RoutingView): boolean => ["bgp-accepted", "bgp-advertised", "bgp-received"].includes(view);
export const routingRow = (item: RoutingStatusItem): RoutingRecord | undefined => item[item.kind as keyof RoutingStatusItem] as RoutingRecord | undefined;

const object = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const string = (v: unknown, max = 192): v is string => typeof v === "string" && v.length <= max;
const number = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const date = (v: unknown): v is string => string(v, 64) && Number.isFinite(Date.parse(v));

export function validateRoutingStatus(value: unknown, view: RoutingView, generation: number): RoutingStatusPage {
  return validateNetworkStatus(value, view, generation);
}

const deliveryKind = { services: "lb_service", backends: "lb_backend", servers: "lb_server", groups: "vrrp_group" } as const;
const deliverySubsystem = (view: DeliveryView) => view === "groups" ? "ha" : "load-balancer";
const isDelivery = (view: string): view is DeliveryView => Object.prototype.hasOwnProperty.call(deliveryKind, view);

function validateNetworkStatus(value: unknown, view: RoutingView | "paths" | DeliveryView, generation: number): RoutingStatusPage {
  const subsystem = isDelivery(view) ? deliverySubsystem(view) : view === "paths" ? "wan" : "routing";
  const label = { wan: "WAN", ha: "VRRP", "load-balancer": "HAProxy", routing: "routing" }[subsystem];
  const fail = (): never => { throw new APIError(0, "M5_STATUS_UNAVAILABLE", `Trạng thái ${label} chưa có dữ liệu hợp lệ cho Running hiện tại.`); };
  if (!object(value) || value.schema !== 1 || value.subsystem !== subsystem || !number(value.generation) || value.generation === 0 || value.generation !== generation || !string(value.snapshot_id, 64) || !/^[a-f0-9]{64}$/.test(value.snapshot_id) || !date(value.snapshot_time)) return fail();
  const state = value.status;
  if (!object(state) || !["DISABLED", "STARTING", "READY", "DEGRADED", "RECOVERY_REQUIRED", "UNKNOWN"].includes(String(state.state)) || !string(state.reason_code, 128) || ["configured", "reachable", "applied", "operational"].some(k => typeof state[k] !== "boolean")) return fail();
  if (!Array.isArray(value.items) || value.items.length > 50 || typeof value.has_more !== "boolean" || typeof value.truncated !== "boolean" || value.next_cursor !== undefined && !string(value.next_cursor, 1024) || value.has_more !== !!value.next_cursor || value.has_more && value.items.length !== 50) return fail();
  const kind = isDelivery(view) ? deliveryKind[view] : view.startsWith("bgp-") && view !== "bgp-neighbors" || view === "routes" ? "route" : ({ "ospf-neighbors": "ospf_neighbor", "ospf-interfaces": "ospf_interface", "bgp-neighbors": "bgp_neighbor", bfd: "bfd_peer", paths: "wan_path" } as Record<string, string>)[view];
  const fields: Record<string, { strings: string[]; numbers: string[]; booleans: string[] }> = {
    ospf_neighbor: { strings: ["router_id", "address", "interface_id", "area", "state"], numbers: ["dead_remaining_ms", "uptime_seconds"], booleans: [] },
    ospf_interface: { strings: ["interface_id", "area", "state", "network_type"], numbers: ["cost", "neighbor_count"], booleans: ["passive"] },
    bgp_neighbor: { strings: ["address", "interface_id", "state"], numbers: ["local_asn", "remote_asn", "uptime_seconds", "accepted_prefixes", "advertised_prefixes"], booleans: ["shutdown"] },
    bfd_peer: { strings: ["address", "local_address", "interface_id", "state"], numbers: ["transmit_ms", "receive_ms", "multiplier"], booleans: [] },
    route: { strings: ["prefix", "protocol", "owner", "source", "interface_id", "gateway"], numbers: ["table", "metric"], booleans: ["metric_reported", "selected", "installed"] },
    wan_path: { strings: ["interface_id", "neighbor_id", "bgp_state", "bfd_state", "probe_state", "probe_reason"], numbers: [], booleans: ["selected", "selection_known"] },
    lb_service: { strings: ["listen_address", "mode", "state", "inspection_mode"], numbers: ["port", "active_connections", "total_connections", "requests"], booleans: [] },
    lb_backend: { strings: ["state", "algorithm"], numbers: ["available_servers", "active_connections"], booleans: [] },
    lb_server: { strings: ["backend_id", "address", "health"], numbers: ["port", "active_connections", "total_connections"], booleans: [] },
    vrrp_group: { strings: ["interface_id", "state", "evidence_source"], numbers: ["vrid", "priority"], booleans: ["vip_present"] },
  };
  if (view === "paths" && (value.has_more || value.items.length > 4)) return fail();
  const ids = new Set<string>();
  for (const item of value.items) {
    if (!object(item) || item.kind !== kind || Object.keys(item).some(k => k !== "kind" && k !== kind)) return fail();
    const row = item[kind], f = fields[kind];
    if (!object(row) || !string(row.id) || !row.id || ids.has(row.id) || row.generation !== generation || !date(row.observed_at) || Date.parse(row.observed_at) > Date.parse(value.snapshot_time) || typeof row.stale !== "boolean" || !string(row.reason, 128) || f.strings.some(k => !string(row[k])) || f.numbers.some(k => !number(row[k])) || f.booleans.some(k => typeof row[k] !== "boolean")) return fail();
    ids.add(row.id);
    if (kind === "route") {
      if (row.nexthops !== null && (!Array.isArray(row.nexthops) || row.nexthops.length > 8 || row.nexthops.some(n => !object(n) || !string(n.gateway) || !string(n.interface_id) || !number(n.weight) || typeof n.active !== "boolean"))) return fail();
      const source: Record<string, string> = { "bgp-accepted": "BGP_ACCEPTED", "bgp-advertised": "BGP_ADVERTISED", "bgp-received": "BGP_RECEIVED" };
      if (view !== "paths" && !isDelivery(view) && peerRoutingView(view) && row.source !== source[view]) return fail();
    }
    if (kind === "vrrp_group" && (!Array.isArray(row.addresses) || row.addresses.length > 32 || row.addresses.some(a => !string(a, 64)) ||
        row.last_transition !== null && !date(row.last_transition))) return fail();
    if (kind === "wan_path") {
      const prefixes = row.selected_prefixes;
      if (!date(row.last_transition) || Date.parse(row.last_transition) > Date.parse(row.observed_at) ||
          !Array.isArray(prefixes) || prefixes.length > 32 || prefixes.some(p => !string(p, 64)) ||
          row.selected !== (row.selection_known === true && prefixes.length > 0)) return fail();
    }
    if (JSON.stringify(item).length > 8192) return fail();
  }
  if (JSON.stringify(value).length > (1 << 20)) return fail();
  return value as RoutingStatusPage;
}

export async function fetchWANStatus(token: string, generation: number, signal: AbortSignal): Promise<RoutingStatusPage> {
  return validateNetworkStatus(await api<unknown>("/api/v1/network-services/status?subsystem=wan&view=paths", { signal }, token, 2000), "paths", generation);
}

export async function fetchDeliveryStatus(token: string, view: DeliveryView, cursor: string, generation: number, signal: AbortSignal): Promise<RoutingStatusPage> {
  const query = new URLSearchParams({ subsystem: deliverySubsystem(view), view, limit: "50" });
  if (cursor) query.set("cursor", cursor);
  return validateNetworkStatus(await api<unknown>(`/api/v1/network-services/status?${query}`, { signal }, token, 2000), view, generation);
}

export async function fetchRoutingStatus(token: string, view: RoutingView, peer: string, cursor: string, generation: number, signal: AbortSignal): Promise<RoutingStatusPage> {
  const query = new URLSearchParams({ subsystem: "routing", view, limit: "50" });
  if (peerRoutingView(view)) query.set("filter", peer);
  if (cursor) query.set("cursor", cursor);
  return validateRoutingStatus(await api<unknown>(`/api/v1/network-services/status?${query}`, { signal }, token, 2000), view, generation);
}
