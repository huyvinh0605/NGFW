// Schema 1 mirrors internal/domain. Zero/absent values are kept verbatim;
// effective defaults and the final network validation belong to the engine.
export type NetworkServicesConfig = {
  schema: number; enabled: boolean;
  routing?: RoutingConfig | null; wan?: WANConfig | null;
  load_balancer?: HAProxyConfig | null; ha?: HAConfig | null;
};
export type RoutingConfig = {
  enabled: boolean; router_id: string; zone_id: string; reachable_prefixes: string[] | null;
  ospf?: OSPFConfig | null; bgp?: BGPConfig | null; bfd: BFDConfig; policy: RoutePolicy;
};
export type Redistribution = { source: string; route_map_id: string };
export type OSPFConfig = {
  enabled: boolean; interfaces: OSPFInterface[] | null; max_paths: number;
  default_originate: boolean; default_route_map?: string; redistribute: Redistribution[] | null;
};
export type OSPFInterface = {
  interface_id: string; area: string; passive?: boolean | null; network_type: string;
  cost: number; hello_seconds: number; dead_seconds: number;
  auth_secret_ref?: string; auth_key_id?: number; bfd_profile_id?: string;
};
export type BGPConfig = {
  enabled: boolean; local_asn: number; neighbors: BGPNeighbor[] | null;
  networks: string[] | null; max_paths: number; redistribute: Redistribution[] | null;
};
export type BGPNeighbor = {
  id: string; address: string; remote_asn: number; interface_id: string; update_source: string;
  shutdown: boolean; auth_secret_ref?: string; bfd_profile_id?: string;
  address_family: {
    family: string; import_route_map: string; export_route_map: string; maximum_prefixes: number;
    default_originate: boolean; default_route_map?: string; retain_received_routes: boolean;
  };
};
export type BFDConfig = {
  enabled: boolean;
  profiles: Array<{ id: string; transmit_ms: number; receive_ms: number; multiplier: number }> | null;
  peers: Array<{ id: string; address: string; local_address: string; interface_id: string; profile_id: string }> | null;
};
export type RoutePolicy = {
  prefix_lists: Array<{ id: string; entries: Array<{ sequence: number; action: string; prefix: string; min_length?: number | null; max_length?: number | null }> | null }> | null;
  route_maps: Array<{ id: string; entries: Array<{ sequence: number; action: string; prefix_list_id?: string; local_preference?: number | null; med?: number | null; prepend_local_as?: number }> | null }> | null;
};
export type WANConfig = {
  enabled: boolean; mode: string; paths: Array<{ id: string; interface_id: string; neighbor_id: string }> | null;
  prefixes: string[] | null;
  health_checks: Array<{ path_id: string; address: string; port: number; interval_ms: number; timeout_ms: number; rise: number; fall: number }> | null;
};
export type HAProxyConfig = {
  enabled: boolean; max_connections: number; tls_min_version: string; log_level: string;
  timeouts: { connect_ms: number; client_ms: number; server_ms: number; check_ms: number };
  services: HAProxyService[] | null; backends: HAProxyBackend[] | null;
};
export type HAProxyService = {
  id: string; listen_address: string; port: number; mode: string; tls_mode: string;
  certificate_ref?: string; backend_id: string;
  access: { source_zones: string[] | null; source_cidrs: string[] | null; inspection_mode: string };
  rules: Array<{ priority: number; host?: string; sni?: string; path_prefix?: string; backend_id: string }> | null;
  redirect_https_service_id?: string; client_timeout_ms?: number; log: boolean;
};
export type HAProxyBackend = {
  id: string; mode: string; algorithm: string;
  servers: Array<{ id: string; address: string; port: number; weight: number; max_connections: number; proxy_protocol: string }> | null;
  health: { kind: string; port?: number; uri?: string; expected_status?: number; interval_ms: number; rise: number; fall: number };
  tls: { enabled: boolean; ca_ref?: string; server_name?: string };
  connect_timeout_ms?: number; server_timeout_ms?: number;
};
export type HAConfig = {
  enabled: boolean; groups: VRRPGroup[] | null; sync_groups: Array<{ id: string; members: string[] | null }> | null;
};
export type VRRPGroup = {
  id: string; interface_id: string; vrid: number; addresses: string[] | null; local_address: string;
  peers: string[] | null; priority: number; preempt: boolean; preempt_delay_seconds: number;
  advert_seconds: number; track_interfaces: string[] | null; track_subsystems: string[] | null;
};
export type NetworkServicesCapabilities = {
  schema: number; supported: string[] | null; available: string[] | null; probed: boolean;
  component_versions: Record<string, string> | null; profile_digest: string;
  limits: Record<string, number> | null; config_mutation_timeout_ms: number;
  unavailable_reasons: string[] | null; production_ready: boolean;
};
export type NetworkSection = "routing" | "wan" | "load_balancer" | "ha";
export const networkFeatures: Record<NetworkSection, string> = { routing: "routing", wan: "wan", load_balancer: "load-balancer", ha: "ha" };
