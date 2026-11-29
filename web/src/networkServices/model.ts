import type { NGFWConfig } from "../types";
import { networkSchema, referenceOptions, type Field } from "./schema";
import { networkFeatures, type NetworkServicesCapabilities, type NetworkServicesConfig } from "./types";

const record = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
export type FieldIssue = { path: string; message: string };

// Inspect only; never rebuild a wire object from fields known by this UI.
// New schema/unknown fields survive other editors, and are read-only here.
export function inspectNetworkShape(value: unknown): { valid: boolean; unknown: string[] } {
  const unknown: string[] = [];
  if (value == null) return { valid: true, unknown };
  let nodes = 0;
  const walk = (v: unknown, f: Field, path: string): boolean => {
    if (++nodes > 100000) return false;
    if (v === undefined || (v === null && f.nullable)) return true;
    if (f.kind === "object") {
      if (!record(v)) return false;
      for (const [key, item] of Object.entries(v)) {
        if (!Object.prototype.hasOwnProperty.call(f.fields!, key)) { if (unknown.length < 64) unknown.push(`${path}.${key}`); continue; }
        if (!walk(item, f.fields![key], `${path}.${key}`)) return false;
      }
      return true;
    }
    if (f.kind === "array") return Array.isArray(v) && v.length <= (f.maxItems ?? 4096) && v.every((item, i) => walk(item, f.item!, `${path}[${i}]`));
    return typeof v === (f.kind === "text" ? "string" : f.kind) && (f.kind !== "number" || Number.isFinite(v));
  };
  if (!record(value)) return { valid: false, unknown };
  // A later schema may have different field types. Preserve it as opaque data.
  if (typeof value.schema === "number" && Number.isInteger(value.schema) && value.schema !== 1) return { valid: true, unknown: ["network_services.schema"] };
  return { valid: walk(value, networkSchema, "network_services"), unknown };
}

export function mutationSupported(caps: NetworkServicesCapabilities | null, n?: NetworkServicesConfig | null): boolean {
  if (!caps || caps.schema !== 1 || caps.config_mutation_timeout_ms !== 190000 || !caps.supported?.length) return false;
  if (n != null) {
    const shape = inspectNetworkShape(n);
    if (n.schema !== 1 || !shape.valid || shape.unknown.length) return false;
    if (caps.limits?.wan_failover_only === 1 && n.wan?.mode && n.wan.mode !== "FRR_FAILOVER") return false;
  }
  return Object.entries(networkFeatures).every(([key, feature]) => n?.[key as keyof typeof networkFeatures] == null || caps.supported!.includes(feature));
}

export function replaceNetworkServices(c: NGFWConfig, n: NetworkServicesConfig | null | undefined): NGFWConfig {
  const result = structuredClone(c);
  if (n === undefined) delete result.network_services;
  else result.network_services = structuredClone(n);
  return result;
}

export const networkFingerprint = (n: NetworkServicesConfig | null | undefined): string => JSON.stringify(n) ?? "absent";

function ipv4(raw: string): number | null {
  const parts = raw.split(".");
  if (parts.length !== 4 || parts.some(x => !/^(0|[1-9]\d{0,2})$/.test(x) || Number(x) > 255)) return null;
  return parts.reduce((n, x) => n * 256 + Number(x), 0);
}

export function validateNetworkDraft(c: NGFWConfig): FieldIssue[] {
  const n = c.network_services, issues: FieldIssue[] = [];
  if (n == null) return issues;
  const issue = (path: string, message: string) => { if (issues.length < 64) issues.push({ path, message }); };
  const shape = inspectNetworkShape(n);
  if (!shape.valid || shape.unknown.length) return [{ path: shape.unknown[0] ?? "network_services", message: "Schema hoặc kiểu dữ liệu chưa được editor hỗ trợ; giữ nguyên cấu hình." }];
  const walk = (v: unknown, f: Field, path: string) => {
    if (v == null && (f.optional || f.nullable && f.kind !== "array")) return;
    if (f.kind === "object") {
      const row = record(v) ? v : {};
      for (const [key, child] of Object.entries(f.fields!)) walk(row[key], child, `${path}.${key}`);
      return;
    }
    if (f.kind === "array") {
      const rows = Array.isArray(v) ? v : [];
      if (rows.length < (f.minItems ?? 0) || rows.length > f.maxItems!) issue(path, `Cần ${f.minItems ?? 0}..${f.maxItems} phần tử.`);
      const keys = new Set<unknown>();
      rows.forEach((row, i) => {
        const key = record(row) ? row.id ?? row.sequence ?? row.priority : row;
        if (key !== undefined && keys.has(key)) issue(`${path}[${i}]`, "Giá trị/ID/sequence bị trùng.");
        keys.add(key); walk(row, f.item!, `${path}[${i}]`);
      });
      return;
    }
    if (f.kind === "number") {
      const num = v === undefined ? 0 : v;
      if (!Number.isSafeInteger(num) || typeof num !== "number" || (num !== 0 || !f.zeroDefault) && (num < f.min! || num > f.max!)) issue(path, `Số nguyên ${f.min}..${f.max}${f.zeroDefault ? ", hoặc 0 để dùng mặc định" : ""}.`);
      return;
    }
    if (f.kind === "boolean") return;
    const value = typeof v === "string" ? v : "";
    if (f.optional && value === "") return;
    if (value.length > 1024 || /[\x00-\x1f\x7f]/.test(value)) issue(path, "Chuỗi quá dài hoặc chứa ký tự điều khiển.");
    if (f.values && !f.values.includes(value)) issue(path, "Chọn một giá trị được hỗ trợ.");
    const unsetRoutingZone = path === "network_services.routing.zone_id" && !n.routing?.enabled && value === "";
    if (f.ref && !unsetRoutingZone && !referenceOptions(f.ref, c).some(row => row.value === value)) issue(path, "Tham chiếu không có trong Candidate.");
    if (f.format === "id" && (!/^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$/.test(value) || /^ngfw_/i.test(value))) issue(path, "ID 1..48 ký tự, không dùng tiền tố ngfw_.");
    if (f.format === "secret" && !/^[A-Za-z0-9][A-Za-z0-9_-]{0,47}@[A-Za-z0-9][A-Za-z0-9_.-]{0,47}$/.test(value)) issue(path, "Cần tham chiếu name@version, không nhập nội dung secret.");
    if (["ipv4", "area"].includes(f.format ?? "")) {
      const ip = ipv4(value), disabledRouter = path === "network_services.routing.router_id" && !n.routing?.enabled && value === "";
      if (!disabledRouter && (ip === null || f.format === "ipv4" && (ip < 0x01000000 || ip >= 0xe0000000 || (ip >>> 24) === 127))) issue(path, "Cần địa chỉ IPv4 canonical phù hợp.");
    }
    if (f.format === "prefix" || f.format === "host-prefix") {
      const [address, bits, extra] = value.split("/"), ip = ipv4(address), length = Number(bits), mask = length === 0 ? 0 : (0xffffffff << (32 - length)) >>> 0;
      if (extra !== undefined || ip === null || !/^(0|[1-9]\d?)$/.test(bits ?? "") || length > 32 || f.format === "prefix" && ((ip & mask) >>> 0) !== ip) issue(path, "Cần IPv4/prefix length canonical.");
    }
  };
  walk(n, networkSchema, "network_services");
  // Cross-object policy, topology, installed secrets and live conflicts remain
  // authoritative server checks. These are the immediate enable prerequisites.
  if (n.routing?.enabled && !(n.routing.reachable_prefixes?.length)) issue("network_services.routing.reachable_prefixes", "Routing cần ít nhất một reachable prefix.");
  if (n.routing?.ospf?.enabled && !(n.routing.ospf.interfaces?.some(x => x.passive === false))) issue("network_services.routing.ospf.interfaces", "OSPF cần ít nhất một interface không passive.");
  if (n.routing?.bgp?.enabled && (!n.routing.bgp.local_asn || !n.routing.bgp.neighbors?.length)) issue("network_services.routing.bgp", "BGP cần local ASN và neighbor.");
  if (n.wan?.enabled && (!n.routing?.enabled || !n.routing.bgp?.enabled || !n.routing.bfd?.enabled || (n.wan.paths?.length ?? 0) < 2 || !n.wan.prefixes?.length || !n.wan.mode)) issue("network_services.wan", "WAN cần routing/BGP/BFD, mode, ít nhất 2 paths và monitored prefix.");
  if (n.wan?.enabled && n.wan.mode === "FRR_FAILOVER" && (n.routing?.bgp?.max_paths ?? 0) > 1) issue("network_services.routing.bgp.max_paths", "FRR Failover yêu cầu BGP Max paths bằng 1 hoặc để mặc định.");
  if (n.load_balancer?.enabled && (!n.load_balancer.services?.length || !n.load_balancer.backends?.length)) issue("network_services.load_balancer", "HAProxy cần service và backend.");
  if (n.ha?.enabled && !n.ha.groups?.length) issue("network_services.ha.groups", "VRRP cần ít nhất một group.");
  return issues;
}
