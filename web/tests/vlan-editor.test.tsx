import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import React from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { NetworkPage } from "../src/App.tsx";
import { VlanPanel } from "../src/network/VlanPanel.tsx";
import { candidateFingerprint, interfaceDeleteBlockers, interfaceDraft, NEW_ZONE, saveInterfaceDraft, validateInterfaceDraft, type InterfaceDraft } from "../src/network/vlanModel.ts";
import { normalizeConfigExport } from "../src/runtimeData.ts";
import type { ConfigExport, NGFWConfig } from "../src/types.ts";

const wire = (): NGFWConfig => JSON.parse(readFileSync(new URL("../../configs/examples/m1-vlan.json", import.meta.url), "utf8"));
const exported = (): ConfigExport => {
  const value = wire();
  return normalizeConfigExport({ running: value, candidate: value, version: { version: 7 }, candidate_valid: true, candidate_validation: { state: "VALID" } })!;
};
const draft = (c = wire()): InterfaceDraft => ({ ...interfaceDraft(c), id: "vlan-20", name: "Users VLAN 20", system_name: "eth1.20", parent_interface_id: "lan-trunk", vlan_id: "20", zone_id: "lan", ipv4: "192.168.20.1/24", ipv6: "fd20::1/64", mtu: "1500", admin_state: true });
const text = (node: ReactTestInstance): string => node.children.map(child => typeof child === "string" ? child : text(child)).join("");
const buttons = (view: ReactTestRenderer, label: string) => view.root.findAllByType("button").filter(item => text(item) === label);
const button = (view: ReactTestRenderer, label: string) => { const items = buttons(view, label); assert.equal(items.length, 1, `Expected one button: ${label}`); return items[0]; };
const field = (view: ReactTestRenderer, name: string) => view.root.findAll(item => ["input", "select", "textarea"].includes(String(item.type)) && item.props.name === name)[0] ?? assert.fail(`Missing ${name}`);
const change = (view: ReactTestRenderer, name: string, value: string) => act(() => field(view, name).props.onChange({ target: { value } }));
const click = (view: ReactTestRenderer, label: string) => act(() => button(view, label).props.onClick());
const submit = async (view: ReactTestRenderer) => { await act(async () => { view.root.findByType("form").props.onSubmit({ preventDefault() {} }); await new Promise(resolve => setImmediate(resolve)); }); };
function fill(view: ReactTestRenderer) { change(view, "vlan_id", "20"); change(view, "zone_id", "lan"); change(view, "ipv4", "192.168.20.1/24"); }

test("VLAN model preserves M3/M4/M5, unknown fields and original objects while saving an atomic new zone", () => {
  const c = wire() as NGFWConfig & { future: unknown };
  c.future = { list: [false, 0] };
  c.request_gate = { enabled: true, future: { value: 1 } } as unknown as NGFWConfig["request_gate"];
  c.network_services = { schema: 1, enabled: false, routing: { future: "keep" } } as unknown as NGFWConfig["network_services"];
  const before = structuredClone(c), d = draft(c);
  d.zone_id = NEW_ZONE; d.new_zone_id = "users20"; d.new_zone_name = "Users 20";
  const next = saveInterfaceDraft(c, d, "vlan");
  assert.deepEqual(c, before);
  assert.deepEqual(next.request_gate, before.request_gate);
  assert.deepEqual(next.network_services, before.network_services);
  assert.deepEqual((next as typeof c).future, before.future);
  assert.equal(next.interfaces.at(-1)?.vlan_id, 20);
  assert.equal(next.interfaces.at(-1)?.zone_id, "users20");
  assert.equal(next.zones.at(-1)?.id, "users20");
  const original = next.interfaces.at(-1)! as typeof next.interfaces[number] & { future: unknown };
  original.future = { preserve: true };
  const edit = interfaceDraft(next, original); edit.name = "Renamed";
  const edited = saveInterfaceDraft(next, edit, "vlan", original);
  assert.deepEqual((edited.interfaces.at(-1) as typeof original).future, original.future);
  assert.equal(next.interfaces.at(-1)?.name, "Users VLAN 20");
});

test("VLAN validation rejects invalid IDs, duplicate bindings/devices, CIDR families and trunk constraints", () => {
  const c = wire();
  assert.deepEqual(validateInterfaceDraft(c, draft(), "vlan"), {});
  for (const [key, value, expected = key] of [
    ["id", "bad id"], ["id", "wan0"], ["name", " "], ["system_name", "eth0"], ["system_name", "name-too-long-123"], ["system_name", "lo"],
    ["vlan_id", "0"], ["vlan_id", "4095"], ["vlan_id", "2.5"], ["vlan_id", "10"], ["parent_interface_id", "wan0"],
    ["zone_id", "missing"], ["mtu", ""], ["mtu", "575"], ["mtu", "1501"], ["mtu", "65536"],
    ["ipv4", "192.168.1.999/24"], ["ipv4", "192.168.1.1"], ["ipv4", "fd00::1/64"], ["ipv4", "10.1.1.1/24\n10.1.1.1/24"],
    ["ipv6", "2001::1/129"], ["ipv6", ":::/64"], ["ipv6", "1.1.1.1/24"], ["ipv6", "fd00::1/64\nfd00:0:0:0:0:0:0:1/64"],
  ] as Array<[keyof InterfaceDraft, string, (keyof InterfaceDraft)?]>) {
    const errors = validateInterfaceDraft(c, { ...draft(), [key]: value }, "vlan");
    assert.ok(errors[expected], `Expected ${expected} for ${key}=${value}`);
  }
  const d = draft(); d.ipv4 = "10.1.1.1/32, 10.2.1.1/24"; d.ipv6 = "::1/128\n2001:db8::2/64";
  assert.deepEqual(validateInterfaceDraft(c, d, "vlan"), {});
  d.zone_id = NEW_ZONE; d.new_zone_id = "lan"; d.new_zone_name = "";
  assert.ok(validateInterfaceDraft(c, d, "vlan").new_zone_id);
  assert.ok(validateInterfaceDraft(c, d, "vlan").new_zone_name);
  c.interfaces.find(item => item.id === "lan-trunk")!.admin_state = false;
  assert.ok(validateInterfaceDraft(c, draft(), "vlan").admin_state);
  assert.equal(validateInterfaceDraft(c, { ...draft(), admin_state: false }, "vlan").admin_state, undefined);
});

test("trunk creation needs an unused device and cannot disable/reduce MTU below its children", () => {
  const c = wire(), d = { ...interfaceDraft(c), id: "trunk2", name: "Trunk 2", system_name: "eth2", mtu: "1500" };
  assert.deepEqual(validateInterfaceDraft(c, d, "trunk"), {});
  const next = saveInterfaceDraft(c, d, "trunk");
  assert.equal(next.interfaces.at(-1)?.mode, "VLAN_PARENT");
  assert.equal(next.interfaces.at(-1)?.zone_id, "");
  assert.deepEqual(next.interfaces.at(-1)?.ipv4_addresses, []);
  assert.equal(Object.hasOwn(next.interfaces.at(-1)!, "parent_interface_id"), false);
  const trunk = c.interfaces.find(item => item.id === "lan-trunk")!, edit = interfaceDraft(c, trunk);
  edit.admin_state = false;
  assert.ok(validateInterfaceDraft(c, edit, "trunk", trunk).admin_state);
  edit.mtu = "1400";
  assert.ok(validateInterfaceDraft(c, edit, "trunk", trunk).mtu);
});

test("delete detects children, routes, M5 refs and a last zone still used by security policy", () => {
  const c = wire(), trunk = c.interfaces.find(item => item.mode === "VLAN_PARENT")!, vlan = c.interfaces.find(item => item.mode === "VLAN_SUBINTERFACE")!;
  assert.match(interfaceDeleteBlockers(c, trunk).join(), /VLAN con/);
  assert.match(interfaceDeleteBlockers(c, vlan).join(), /Zone lan/);
  c.routes.push({ id: "via-vlan", destination_cidr: "10.2.0.0/24", gateway: "", interface_id: vlan.id, metric: 1, enabled: true });
  c.network_services = { schema: 1, enabled: false, ha: { groups: [{ interface_id: vlan.id, track_interfaces: [trunk.id] }] } } as unknown as NGFWConfig["network_services"];
  assert.match(interfaceDeleteBlockers(c, vlan).join(), /Route via-vlan/);
  assert.match(interfaceDeleteBlockers(c, vlan).join(), /network_services.ha.groups.0.interface_id/);
  assert.match(interfaceDeleteBlockers(c, trunk).join(), /track_interfaces/);
  c.routes = []; c.policies = []; c.nat_rules = []; delete c.network_services;
  assert.deepEqual(interfaceDeleteBlockers(c, vlan), []);
});

test("create dialog auto-fills identity, validates without writes, adds zone and submits exactly once", async () => {
  const c = wire(), writes: NGFWConfig[] = [], editing: boolean[] = [];
  let resolveSave!: (value: boolean) => void;
  let view!: ReactTestRenderer;
  act(() => { view = create(<VlanPanel candidate={c} disabled={false} onEditing={value => editing.push(value)} onSave={async value => { writes.push(value); return new Promise(resolve => { resolveSave = resolve; }); }}/>); });
  assert.equal(buttons(view, "Thêm VLAN").length, 1);
  click(view, "Thêm VLAN");
  assert.equal(editing.at(-1), true);
  await submit(view);
  assert.equal(writes.length, 0);
  assert.ok(view.root.findAll(item => item.props.role === "alert").length);
  change(view, "vlan_id", "20");
  assert.equal(field(view, "id").props.value, "vlan-20");
  assert.equal(field(view, "system_name").props.value, "eth1.20");
  change(view, "id", "custom-users"); change(view, "vlan_id", "21");
  assert.equal(field(view, "id").props.value, "custom-users");
  change(view, "zone_id", NEW_ZONE); change(view, "new_zone_id", "users21"); change(view, "new_zone_name", "Users 21");
  await submit(view); await submit(view);
  assert.equal(writes.length, 1);
  assert.equal(button(view, "Lưu vào Candidate").props.disabled, true);
  assert.equal(button(view, "Hủy").props.disabled, true);
  assert.equal(writes[0].interfaces.at(-1)?.vlan_id, 21);
  assert.equal(writes[0].zones.at(-1)?.id, "users21");
  await act(async () => { resolveSave(true); });
  assert.equal(view.root.findAllByType("form").length, 0);
  assert.equal(editing.at(-1), false);
  act(() => view.unmount());
});

test("cancel does not save, API rejection keeps fields and error visible, and retry succeeds", async () => {
  let writes = 0, succeed = false, view!: ReactTestRenderer;
  const props = { candidate: wire(), disabled: false, onEditing: () => {}, onSave: async (_: NGFWConfig, report?: (error: unknown) => void) => { writes++; if (!succeed) report?.(new Error("Trunk not found")); return succeed; } };
  act(() => { view = create(<VlanPanel {...props}/>); });
  click(view, "Thêm VLAN"); click(view, "Hủy"); assert.equal(writes, 0);
  click(view, "Thêm VLAN"); fill(view); await submit(view);
  assert.equal(writes, 1);
  assert.equal(field(view, "ipv4").props.value, "192.168.20.1/24");
  assert.ok(view.root.findAll(item => item.props.role === "alert" && text(item).includes("Trunk not found")).length);
  succeed = true; await submit(view);
  assert.equal(writes, 2); assert.equal(view.root.findAllByType("form").length, 0);
  act(() => view.unmount());
});

test("polling never resets a draft and stale Candidate cannot be overwritten", async () => {
  let writes = 0, view!: ReactTestRenderer;
  const c = wire(), before = candidateFingerprint(c);
  const props = { candidate: c, disabled: false, onEditing: () => {}, onSave: async () => { writes++; return true; } };
  act(() => { view = create(<VlanPanel {...props}/>); });
  click(view, "Thêm VLAN"); fill(view);
  const updated = structuredClone(c); updated.default_deny = !updated.default_deny;
  act(() => view.update(<VlanPanel {...props} candidate={updated}/>));
  assert.equal(field(view, "ipv4").props.value, "192.168.20.1/24");
  await submit(view); assert.equal(writes, 0);
  assert.ok(view.root.findAll(item => item.props.role === "alert" && text(item).includes("Candidate vừa thay đổi")).length);
  assert.equal(candidateFingerprint(c), before);
  act(() => view.unmount());
});

test("edit replaces one VLAN, and delete requires confirmation and honors dependency blockers", async () => {
  let view!: ReactTestRenderer;
  const c = wire(), writes: NGFWConfig[] = [];
  const props = { candidate: c, disabled: false, onEditing: () => {}, onSave: async (next: NGFWConfig) => { writes.push(next); return true; } };
  act(() => { view = create(<VlanPanel {...props}/>); });
  const editButton = view.root.findAllByType("button").find(item => item.props["aria-label"] === "Sửa LAN VLAN 10")!;
  act(() => editButton.props.onClick());
  assert.equal(field(view, "id").props.disabled, true);
  change(view, "name", "Staff VLAN"); await submit(view);
  assert.equal(writes[0].interfaces.length, c.interfaces.length);
  assert.equal(writes[0].interfaces.find(item => item.id === "lan-vlan10")?.name, "Staff VLAN");
  const remove = () => act(() => view.root.findAllByType("button").find(item => item.props["aria-label"] === "Xóa LAN VLAN 10")!.props.onClick());
  remove(); assert.equal(button(view, "Xóa khỏi Candidate").props.disabled, true);
  await submit(view); assert.equal(writes.length, 1);
  click(view, "Hủy");
  const free = structuredClone(c); free.policies = []; free.nat_rules = [];
  act(() => view.update(<VlanPanel {...props} candidate={free}/>));
  remove(); assert.equal(writes.length, 1); await submit(view);
  assert.equal(writes.length, 2);
  assert.ok(!writes[1].interfaces.some(item => item.id === "lan-vlan10"));
  assert.deepEqual(writes[1].zones, free.zones);
  act(() => view.unmount());
});

test("trunk dialog works without a parent; read-only state and missing trunk disable writes", async () => {
  const c = wire(); c.interfaces = c.interfaces.filter(item => item.mode === "L3");
  let writes = 0, view!: ReactTestRenderer;
  const props = { candidate: c, disabled: false, onEditing: () => {}, onSave: async () => { writes++; return true; } };
  act(() => { view = create(<VlanPanel {...props}/>); });
  assert.equal(button(view, "Thêm VLAN").props.disabled, true);
  click(view, "Thêm cổng trunk");
  for (const [name, value] of [["id", "trunk2"], ["name", "Trunk 2"], ["system_name", "eth2"]]) change(view, name, value);
  await submit(view); assert.equal(writes, 1);
  act(() => view.update(<VlanPanel {...props} disabled/>));
  assert.equal(button(view, "Thêm cổng trunk").props.disabled, true);
  // Guards also protect programmatic/stale click handlers.
  click(view, "Thêm cổng trunk"); assert.equal(view.root.findAllByType("form").length, 0);
  act(() => view.unmount());
});

test("network page has one Validate/Commit/Rollback, honors validation, locks during editing and preserves navigation", async () => {
  const calls: string[] = [];
  const config = exported(); config.candidate.default_deny = false;
  let view!: ReactTestRenderer;
  const props = { config, canEdit: true, onSave: async () => true, onValidate: async () => { calls.push("validate"); return true; }, onCommit: async (comment: string) => { calls.push(`commit:${comment}`); return true; }, onRollback: async () => { calls.push("rollback"); return true; }, onNavigate: () => { calls.push("navigate"); } };
  act(() => { view = create(<NetworkPage {...props}/>); });
  assert.equal(button(view, "Commit").props.disabled, false);
  await act(async () => { button(view, "Validate").props.onClick(); });
  await act(async () => { button(view, "Commit").props.onClick(); });
  await act(async () => { button(view, "Rollback").props.onClick(); });
  assert.deepEqual(calls, ["validate", "commit:", "rollback"]);
  click(view, "Thêm VLAN");
  assert.equal(button(view, "Validate").props.disabled, true);
  assert.equal(button(view, "Commit").props.disabled, true);
  click(view, "Hủy");
  act(() => view.update(<NetworkPage {...props} config={{ ...config, candidate_validation_state: "NOT_RUN" }}/>));
  assert.equal(button(view, "Commit").props.disabled, true);
  act(() => view.update(<NetworkPage {...props} canEdit={false}/>));
  assert.equal(button(view, "Validate").props.disabled, true);
  assert.equal(button(view, "Thêm VLAN").props.disabled, true);
  click(view, "Cấu hình JSON"); assert.equal(calls.at(-1), "navigate");
  act(() => view.unmount());
});

test("wire normalization retains VLAN parent/tag and future interface fields", () => {
  const c = wire();
  Object.assign(c.interfaces[2], { future_vlan_option: { false: false } });
  const result = normalizeConfigExport({ running: c, candidate: c });
  assert.equal(result?.candidate.interfaces[1].zone_id, "", "a VLAN trunk with no zone must not acquire an unknown zone");
  assert.equal(result?.candidate.interfaces[2].parent_interface_id, "lan-trunk");
  assert.equal(result?.candidate.interfaces[2].vlan_id, 10);
  assert.deepEqual((result?.candidate.interfaces[2] as unknown as Record<string, unknown>).future_vlan_option, { false: false });
});
