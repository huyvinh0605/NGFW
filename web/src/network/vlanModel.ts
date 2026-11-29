import type { InterfaceConfig, NGFWConfig, Zone } from "../types";

export type InterfaceDraft = {
  id: string;
  name: string;
  system_name: string;
  parent_interface_id: string;
  vlan_id: string;
  zone_id: string;
  ipv4: string;
  ipv6: string;
  mtu: string;
  admin_state: boolean;
  new_zone_id: string;
  new_zone_name: string;
};
export type DraftIssues = Partial<Record<keyof InterfaceDraft, string>>;
export const NEW_ZONE = "__new_zone__";
export const candidateFingerprint = (value: NGFWConfig): string => JSON.stringify(value);
const identifier = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/;
const deviceName = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$/;
export const addressLines = (text: string): string[] => text.trim().split(/[\s,]+/).filter(Boolean);

export function interfaceDraft(config: NGFWConfig, value?: InterfaceConfig): InterfaceDraft {
  const parent = config.interfaces.find(item => item.mode === "VLAN_PARENT");
  return {
    id: value?.id ?? "", name: value?.name ?? "", system_name: value?.system_name ?? "",
    parent_interface_id: value?.parent_interface_id ?? parent?.id ?? "", vlan_id: value?.vlan_id ? String(value.vlan_id) : "",
    zone_id: value?.zone_id ?? "", ipv4: (value?.ipv4_addresses ?? []).join("\n"), ipv6: (value?.ipv6_addresses ?? []).join("\n"),
    mtu: String(value?.mtu ?? (parent?.mtu || 1500)), admin_state: value?.admin_state ?? true,
    new_zone_id: "", new_zone_name: "",
  };
}

function cidrKey(value: string, family: 4 | 6): string | null {
  const parts = value.split("/");
  if (parts.length !== 2 || !/^\d{1,3}$/.test(parts[1])) return null;
  const [host, prefix] = parts;
  if (Number(prefix) > (family === 4 ? 32 : 128)) return null;
  if (family === 4) {
    const octets = host.split(".");
    if (octets.length !== 4 || octets.some(part => !/^(0|[1-9]\d{0,2})$/.test(part) || Number(part) > 255)) return null;
    return `${host}/${Number(prefix)}`;
  }
  if (!host.includes(":") || /[^a-fA-F0-9:.]/.test(host)) return null;
  try { return `${new URL(`http://[${host}]/`).hostname}/${Number(prefix)}`; }
  catch { return null; }
}

export function validateInterfaceDraft(config: NGFWConfig, draft: InterfaceDraft, kind: "vlan" | "trunk", original?: InterfaceConfig): DraftIssues {
  const errors: DraftIssues = {};
  const others = config.interfaces.filter(item => item.id !== original?.id);
  const id = draft.id.trim(), systemName = draft.system_name.trim();
  if (!identifier.test(id)) errors.id = "ID gồm 1–64 chữ, số, dấu chấm, gạch ngang hoặc gạch dưới; bắt đầu bằng chữ/số.";
  else if (others.some(item => item.id === id)) errors.id = "ID interface đã tồn tại.";
  if (original && id !== original.id) errors.id = "ID của interface đang có phải được giữ nguyên.";
  if (!draft.name.trim()) errors.name = "Nhập tên hiển thị.";
  if (!deviceName.test(systemName)) errors.system_name = "Tên cổng Linux gồm 1–15 ký tự: chữ, số, dấu chấm, gạch ngang hoặc gạch dưới.";
  else if (systemName === "lo") errors.system_name = "Không dùng cổng loopback làm cổng VLAN.";
  else if (others.some(item => item.system_name === systemName)) errors.system_name = "Cổng Linux này đã có trong Candidate. Cổng trunk cần một cổng chưa được cấu hình.";
  const mtu = Number(draft.mtu);
  if (!/^\d+$/.test(draft.mtu) || !Number.isInteger(mtu) || (mtu !== 0 && (mtu < 576 || mtu > 65535))) errors.mtu = "MTU là số nguyên 576–65535, hoặc 0 để dùng mặc định.";
  if (kind === "trunk") {
    const children = original ? config.interfaces.filter(item => item.parent_interface_id === original.id) : [];
    if (!draft.admin_state && children.some(item => item.admin_state)) errors.admin_state = "Tắt các VLAN con trước khi tắt cổng trunk.";
    if (mtu > 0 && children.some(item => item.mtu > mtu)) errors.mtu = "MTU cổng trunk không được nhỏ hơn MTU của VLAN con.";
    return errors;
  }
  const parent = config.interfaces.find(item => item.id === draft.parent_interface_id && item.mode === "VLAN_PARENT");
  if (!parent) errors.parent_interface_id = "Chọn cổng VLAN_PARENT. Nếu chưa có, hãy thêm cổng trunk trước.";
  else {
    if (draft.admin_state && !parent.admin_state) errors.admin_state = "Cổng trunk đang tắt; bật trunk hoặc lưu VLAN ở trạng thái tắt.";
    if (mtu > 0 && parent.mtu > 0 && mtu > parent.mtu) errors.mtu = `MTU không được vượt quá ${parent.mtu} của cổng trunk.`;
  }
  const vlan = Number(draft.vlan_id);
  if (!/^\d+$/.test(draft.vlan_id) || !Number.isInteger(vlan) || vlan < 1 || vlan > 4094) errors.vlan_id = "VLAN ID phải là số nguyên từ 1 đến 4094.";
  else if (others.some(item => item.parent_interface_id === draft.parent_interface_id && item.vlan_id === vlan)) errors.vlan_id = "VLAN ID này đã được dùng trên cùng cổng trunk.";
  if (draft.zone_id === NEW_ZONE) {
    if (!identifier.test(draft.new_zone_id.trim())) errors.new_zone_id = "Zone ID không hợp lệ (1–64 chữ/số, dấu chấm, gạch ngang, gạch dưới).";
    else if (config.zones.some(zone => zone.id === draft.new_zone_id.trim())) errors.new_zone_id = "Zone ID đã tồn tại; chọn zone đó trong danh sách.";
    if (!draft.new_zone_name.trim()) errors.new_zone_name = "Nhập tên zone mới.";
  } else if (!config.zones.some(zone => zone.id === draft.zone_id)) errors.zone_id = "Chọn zone cho VLAN.";
  for (const [key, family] of [["ipv4", 4], ["ipv6", 6]] as const) {
    const values = addressLines(draft[key]);
    const keys = values.map(value => cidrKey(value, family));
    if (keys.some(value => value === null)) errors[key] = `Nhập IPv${family} kèm prefix, ví dụ ${family === 4 ? "192.168.20.1/24" : "fd20::1/64"}.`;
    else if (new Set(keys).size !== keys.length) errors[key] = "Địa chỉ bị lặp trong danh sách.";
  }
  return errors;
}

// Keep the complete Candidate and all fields not owned by this form.
export function saveInterfaceDraft(config: NGFWConfig, draft: InterfaceDraft, kind: "vlan" | "trunk", original?: InterfaceConfig): NGFWConfig {
  if (Object.keys(validateInterfaceDraft(config, draft, kind, original)).length) throw new Error("Thông tin interface chưa hợp lệ.");
  const next = structuredClone(config);
  const value: InterfaceConfig = {
    ...structuredClone(original ?? {}), id: draft.id.trim(), name: draft.name.trim(), system_name: draft.system_name.trim(),
    mode: kind === "vlan" ? "VLAN_SUBINTERFACE" : "VLAN_PARENT", mtu: Number(draft.mtu), admin_state: draft.admin_state,
    zone_id: kind === "vlan" ? draft.zone_id === NEW_ZONE ? draft.new_zone_id.trim() : draft.zone_id : "",
    ipv4_addresses: kind === "vlan" ? addressLines(draft.ipv4) : [], ipv6_addresses: kind === "vlan" ? addressLines(draft.ipv6) : [],
  };
  if (kind === "vlan") {
    value.parent_interface_id = draft.parent_interface_id;
    value.vlan_id = Number(draft.vlan_id);
    if (draft.zone_id === NEW_ZONE) next.zones.push({ id: draft.new_zone_id.trim(), name: draft.new_zone_name.trim(), description: "" } satisfies Zone);
  } else {
    delete value.parent_interface_id;
    delete value.vlan_id;
  }
  if (original) next.interfaces = next.interfaces.map(item => item.id === original.id ? value : item);
  else next.interfaces.push(value);
  return next;
}

function references(value: unknown, id: string, keys: Set<string>, path = ""): string[] {
  if (!value || typeof value !== "object") return [];
  return Object.entries(value).flatMap(([key, child]) => {
    const location = path ? `${path}.${key}` : key;
    if (keys.has(key) && (child === id || Array.isArray(child) && child.includes(id))) return [location];
    return references(child, id, keys, location);
  });
}

export function interfaceDeleteBlockers(config: NGFWConfig, value: InterfaceConfig): string[] {
  const blockers = config.interfaces.filter(item => item.parent_interface_id === value.id).map(item => `VLAN con ${item.name} (${item.id})`);
  blockers.push(...config.routes.filter(route => route.interface_id === value.id).map(route => `Route ${route.id}`));
  blockers.push(...references(config.network_services, value.id, new Set(["interface_id", "interface_ids", "track_interfaces"]), "network_services"));
  if (value.zone_id && !config.interfaces.some(item => item.id !== value.id && item.zone_id === value.zone_id)) {
    const refs = references({ policies: config.policies, nat_rules: config.nat_rules, network_services: config.network_services }, value.zone_id,
      new Set(["zone_id", "source_zone", "destination_zone", "source_zones", "destination_zones"]));
    blockers.push(...refs.map(path => `Zone ${value.zone_id} còn được dùng tại ${path}`));
  }
  return blockers;
}
