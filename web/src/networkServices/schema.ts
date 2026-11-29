import type { NGFWConfig } from "../types";

export type Reference = "interfaces" | "data-interfaces" | "zones" | "routing-zones" | "route-maps" | "prefix-lists" | "bfd-profiles" | "neighbors" | "wan-paths" | "backends" | "services" | "ha-groups" | "local-addresses";
export type Field = {
  kind: "object" | "array" | "text" | "number" | "boolean";
  label: string; fields?: Record<string, Field>; item?: Field;
  optional?: boolean; nullable?: boolean; initial?: unknown;
  min?: number; max?: number; zeroDefault?: boolean; maxItems?: number; minItems?: number;
  values?: readonly string[]; ref?: Reference; format?: "id" | "secret" | "ipv4" | "prefix" | "host-prefix" | "area";
  hint?: string;
};
const object = (label: string, fields: Record<string, Field>, optional = false): Field => ({ kind: "object", label, fields, optional, nullable: optional });
const array = (label: string, item: Field, maxItems: number, minItems = 0): Field => ({ kind: "array", label, item, maxItems, minItems, nullable: true });
const text = (label: string, format?: Field["format"], optional = false): Field => ({ kind: "text", label, format, optional });
const number = (label: string, min: number, max: number, zeroDefault = false, optional = false): Field => ({ kind: "number", label, min, max, zeroDefault, optional });
const choice = (label: string, values: string[], optional = false): Field => ({ ...text(label, undefined, optional), values });
const ref = (label: string, target: Reference, optional = false): Field => ({ ...text(label, undefined, optional), ref: target });
const bool = (label: string): Field => ({ kind: "boolean", label });
const id = () => text("ID", "id");
const ip = (label: string) => text(label, "ipv4");
const prefixes = (label: string, max: number) => array(label, text("Prefix IPv4", "prefix"), max);
const secret = (label: string): Field => ({ ...text(label, "secret", true), hint: "Tham chiếu name@version đã cài trên máy chủ." });
const paths = () => number("Số đường tối đa (0 = 1)", 1, 8, true);
const redistribute = (sources: string[]) => array("Redistribution", object("Nguồn", { source: choice("Nguồn route", sources), route_map_id: ref("Route-map", "route-maps") }), 3);
const timeout = (label: string, min: number, max: number, optional = false): Field => ({ ...number(label, min, max, true, optional), hint: "0: dùng mặc định của engine." });

export const networkSchema = object("M5", {
  schema: { ...number("Schema", 1, 1), initial: 1 }, enabled: bool("Bật M5"),
  routing: object("Routing", {
    enabled: bool("Bật routing"), router_id: ip("Router ID"), zone_id: ref("Zone định tuyến", "routing-zones"), reachable_prefixes: prefixes("Reachable prefixes", 256),
    policy: object("Route policy", {
      prefix_lists: array("Prefix lists", object("Prefix list", { id: id(), entries: array("Entries", object("Entry", {
        sequence: number("Sequence", 1, 65535), action: choice("Action", ["PERMIT", "DENY"]), prefix: text("Prefix", "prefix"),
        min_length: { ...number("Min length", 0, 32, false, true), nullable: true }, max_length: { ...number("Max length", 0, 32, false, true), nullable: true },
      }), 128, 1) }), 64),
      route_maps: array("Route maps", object("Route map", { id: id(), entries: array("Entries", object("Entry", {
        sequence: number("Sequence", 1, 65535), action: choice("Action", ["PERMIT", "DENY"]), prefix_list_id: ref("Prefix list", "prefix-lists", true),
        local_preference: { ...number("Local preference", 0, 4294967295, false, true), nullable: true }, med: { ...number("MED", 0, 4294967295, false, true), nullable: true }, prepend_local_as: number("Prepend local AS", 0, 3, false, true),
      }), 128, 1) }), 64),
    }),
    ospf: object("OSPF", {
      enabled: bool("Bật OSPF"), max_paths: paths(), default_originate: bool("Quảng bá default route"), default_route_map: ref("Default route-map", "route-maps", true),
      interfaces: array("OSPF interfaces", object("OSPF interface", {
        interface_id: ref("Interface", "data-interfaces"), area: text("Area", "area"),
        passive: { ...bool("Passive"), optional: true, nullable: true, hint: "Để mặc định: passive. Phải chọn false để tạo adjacency." },
        network_type: choice("Network type", ["", "BROADCAST", "POINT_TO_POINT"]), cost: number("Cost", 0, 65535),
        hello_seconds: timeout("Hello (giây)", 1, 60), dead_seconds: timeout("Dead (giây)", 1, 240),
        auth_secret_ref: secret("Authentication secret"), auth_key_id: number("Auth key ID", 0, 255, false, true), bfd_profile_id: ref("BFD profile", "bfd-profiles", true),
      }), 32), redistribute: redistribute(["CONNECTED", "M1_STATIC", "BGP"]),
    }, true),
    bgp: object("BGP", {
      enabled: bool("Bật BGP"), local_asn: number("Local ASN", 1, 4294967294, true), max_paths: paths(), networks: prefixes("Networks", 256),
      neighbors: array("BGP neighbors", object("Neighbor", {
        id: id(), address: ip("Peer address"), remote_asn: number("Remote ASN", 1, 4294967294), interface_id: ref("Interface", "data-interfaces"), update_source: ref("Update source", "local-addresses"),
        shutdown: bool("Shutdown"), auth_secret_ref: secret("Authentication secret"), bfd_profile_id: ref("BFD profile", "bfd-profiles", true),
        address_family: object("Address family", {
          family: choice("Family", ["IPV4_UNICAST"]), import_route_map: ref("Import route-map", "route-maps"), export_route_map: ref("Export route-map", "route-maps"),
          maximum_prefixes: { ...number("Maximum prefixes (0 = 256)", 1, 4096, true), hint: "Khi giữ received routes, giới hạn tính cả prefix bị policy từ chối; nếu không, tính prefix được chấp nhận." }, default_originate: bool("Quảng bá default route"), default_route_map: ref("Default route-map", "route-maps", true), retain_received_routes: bool("Giữ received routes"),
        }),
      }), 32), redistribute: redistribute(["CONNECTED", "M1_STATIC", "OSPF"]),
    }, true),
    bfd: object("BFD", {
      enabled: bool("Bật BFD"), profiles: array("BFD profiles", object("Profile", {
        id: id(), transmit_ms: timeout("Transmit (ms)", 100, 60000), receive_ms: timeout("Receive (ms)", 100, 60000), multiplier: number("Multiplier (0 = 3)", 2, 50, true),
      }), 16),
      peers: array("BFD peers", object("Peer", { id: id(), address: ip("Peer address"), local_address: ref("Local address", "local-addresses"), interface_id: ref("Interface", "data-interfaces"), profile_id: ref("Profile", "bfd-profiles") }), 128),
    }),
  }, true),
  wan: object("WAN", {
    enabled: bool("Bật multi-WAN"), mode: choice("Mode", ["", "FRR_FAILOVER", "FRR_ECMP"]), prefixes: prefixes("Monitored prefixes", 32),
    paths: array("Paths", object("Path", { id: id(), interface_id: ref("Interface", "data-interfaces"), neighbor_id: ref("BGP neighbor", "neighbors") }), 4),
    health_checks: array("TCP health checks", object("Health check", {
      path_id: ref("WAN path", "wan-paths"), address: ip("Địa chỉ probe"), port: number("Port", 1, 65535), interval_ms: timeout("Interval (ms)", 1000, 60000), timeout_ms: timeout("Timeout (ms)", 100, 5000), rise: number("Rise", 1, 10, true), fall: number("Fall", 1, 10, true),
    }), 4),
  }, true),
  load_balancer: object("HAProxy", {
    enabled: bool("Bật HAProxy"), max_connections: number("Max connections (0 = 2048)", 1, 20000, true), tls_min_version: choice("TLS tối thiểu", ["", "TLS12", "TLS13"]), log_level: choice("Log level", ["", "ERROR", "WARNING", "INFO"]),
    timeouts: object("Timeouts", { connect_ms: timeout("Connect (ms)", 100, 60000), client_ms: timeout("Client (ms)", 1000, 3600000), server_ms: timeout("Server (ms)", 1000, 3600000), check_ms: timeout("Check (ms)", 100, 10000) }),
    backends: array("Backends", object("Backend", {
      id: id(), mode: choice("Mode", ["TCP", "HTTP"]), algorithm: choice("Algorithm", ["", "ROUND_ROBIN", "LEAST_CONNECTIONS", "SOURCE_HASH"]),
      connect_timeout_ms: timeout("Connect timeout (ms)", 100, 60000, true), server_timeout_ms: timeout("Server timeout (ms)", 1000, 3600000, true),
      servers: array("Servers", object("Server", { id: id(), address: ip("Address"), port: number("Port", 1, 65535), weight: number("Weight (0 = 1)", 1, 256, true), max_connections: number("Max connections", 0, 20000), proxy_protocol: choice("PROXY protocol", ["", "OFF", "V1", "V2"]) }), 32, 1),
      health: object("Health check", { kind: choice("Kind", ["", "TCP", "HTTP"]), port: number("Port (0 = server port)", 0, 65535, false, true), uri: text("HTTP URI", undefined, true), expected_status: number("HTTP status (0 = 200)", 100, 599, true, true), interval_ms: timeout("Interval (ms)", 500, 60000), rise: number("Rise", 1, 10, true), fall: number("Fall", 1, 10, true) }),
      tls: object("TLS tới backend", { enabled: bool("Bật TLS tới backend"), ca_ref: secret("CA reference"), server_name: text("Server name", undefined, true) }),
    }), 64),
    services: array("Services", object("Service", {
      id: id(), listen_address: ref("Listen address", "local-addresses"), port: number("Port", 1, 65535), mode: choice("Mode", ["TCP", "HTTP"]), tls_mode: choice("TLS mode", ["", "NONE", "TERMINATE", "PASSTHROUGH"]), certificate_ref: secret("Certificate reference"), backend_id: ref("Default backend", "backends"),
      access: object("Admission", { source_zones: array("Source zones", ref("Zone", "zones"), 64, 1), source_cidrs: array("Source CIDRs", text("CIDR", "prefix"), 32, 1), inspection_mode: choice("Inspection mode", ["DELIVERY_ONLY"]) }),
      rules: array("Host / SNI / path rules", object("Rule", { priority: number("Priority", 1, 65535), host: text("Host", undefined, true), sni: text("SNI", undefined, true), path_prefix: text("Path prefix", undefined, true), backend_id: ref("Backend", "backends") }), 64),
      redirect_https_service_id: ref("HTTPS redirect target", "services", true), client_timeout_ms: timeout("Client timeout (ms)", 1000, 3600000, true), log: bool("Ghi access log"),
    }), 32),
  }, true),
  ha: object("HA / VRRP", {
    enabled: bool("Bật VRRP"), groups: array("VRRP groups", object("Group", {
      id: id(), interface_id: ref("Interface", "data-interfaces"), vrid: number("VRID", 1, 255), addresses: array("VIP addresses", text("VIP / prefix length", "host-prefix"), 8, 1), local_address: ref("Local source address", "local-addresses"), peers: array("Unicast peers", ip("Peer address"), 3, 1),
      priority: number("Priority (0 = 100)", 1, 254, true), preempt: bool("Preempt"), preempt_delay_seconds: number("Preempt delay (giây)", 0, 1000), advert_seconds: number("Advert (giây, 0 = 1)", 1, 10, true),
      track_interfaces: array("Tracked interfaces", ref("Interface", "interfaces"), 32), track_subsystems: array("Tracked subsystems", choice("Subsystem", ["ENGINE", "FRR", "HAPROXY"]), 3),
    }), 8), sync_groups: array("Sync groups", object("Sync group", { id: id(), members: array("Members", ref("VRRP group", "ha-groups"), 8, 2) }), 4),
  }, true),
});

export function fieldDefault(field: Field): unknown {
  if (field.initial !== undefined) return structuredClone(field.initial);
  if (field.kind === "object") return Object.fromEntries(Object.entries(field.fields!).filter(([, f]) => !f.optional).map(([key, f]) => [key, fieldDefault(f)]));
  if (field.kind === "array") return [];
  if (field.kind === "boolean") return false;
  if (field.kind === "number") return 0;
  return field.values?.[0] ?? "";
}

export function referenceOptions(ref: Reference, c: NGFWConfig): Array<{ value: string; label: string }> {
  const n = c.network_services, r = n?.routing;
  const ids = (rows: Array<{ id: string }> | null | undefined) => (rows ?? []).map(row => ({ value: row.id, label: row.id }));
  const mgmt = new Set(c.interfaces.filter(i => i.mode === "MANAGEMENT" || i.zone_id.toLowerCase() === "mgmt").map(i => i.zone_id));
  const data = c.interfaces.filter(i => i.admin_state && !mgmt.has(i.zone_id) && ["L3", "VLAN_SUBINTERFACE"].includes(i.mode) && i.ipv4_addresses.length > 0);
  switch (ref) {
    case "interfaces": return c.interfaces.map(i => ({ value: i.id, label: `${i.name} (${i.system_name})` }));
    case "data-interfaces": return data.map(i => ({ value: i.id, label: `${i.name} (${i.system_name})` }));
    case "zones": return c.zones.map(z => ({ value: z.id, label: z.name }));
    case "routing-zones": return c.zones.filter(z => !mgmt.has(z.id)).map(z => ({ value: z.id, label: z.name }));
    case "local-addresses": return data.flatMap(i => i.ipv4_addresses.map(a => ({ value: a.split("/")[0], label: `${a.split("/")[0]} (${i.name})` })));
    case "route-maps": return ids(r?.policy?.route_maps);
    case "prefix-lists": return ids(r?.policy?.prefix_lists);
    case "bfd-profiles": return ids(r?.bfd?.profiles);
    case "neighbors": return ids(r?.bgp?.neighbors);
    case "wan-paths": return ids(n?.wan?.paths);
    case "backends": return ids(n?.load_balancer?.backends);
    case "services": return ids(n?.load_balancer?.services);
    case "ha-groups": return ids(n?.ha?.groups);
  }
}
