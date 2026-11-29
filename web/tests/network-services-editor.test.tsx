import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import React from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { ConfigStatusBar, ConfigurationPage } from "../src/App.tsx";
import { normalizeConfigExport } from "../src/runtimeData.ts";
import { NetworkServicesEditor } from "../src/networkServices/Editor.tsx";
import { NetworkServicesPage, type NetworkServicesPageProps } from "../src/networkServices/Page.tsx";
import { fetchNetworkServicesCapabilities } from "../src/networkServices/api.ts";
import { inspectNetworkShape, mutationSupported, replaceNetworkServices, validateNetworkDraft } from "../src/networkServices/model.ts";
import { referenceOptions } from "../src/networkServices/schema.ts";
import type { NetworkServicesCapabilities } from "../src/networkServices/types.ts";
import type { ConfigExport, NGFWConfig } from "../src/types.ts";

const wire = () => JSON.parse(readFileSync(new URL("../../internal/config/testdata/m5-editor.json", import.meta.url), "utf8")) as NGFWConfig;
const exported = (): ConfigExport => {
  const c = wire(), e = normalizeConfigExport({ running: c, candidate: c, version: { version: 1 }, candidate_valid: true, candidate_validation: { state: "VALID" } });
  assert.ok(e); return e;
};
const capabilities = (): NetworkServicesCapabilities => ({ schema: 1, supported: ["routing", "wan", "load-balancer", "ha"], available: null, probed: false, component_versions: null, profile_digest: "", limits: null, config_mutation_timeout_ms: 190000, unavailable_reasons: null, production_ready: false });
const text = (n: ReactTestInstance): string => n.children.map(x => typeof x === "string" ? x : text(x)).join("");
const button = (v: ReactTestRenderer, label: string) => v.root.findAllByType("button").find(b => text(b) === label) ?? assert.fail(`Missing ${label}`);
const field = (v: ReactTestRenderer, name: string) => v.root.findAll(n => (n.type === "input" || n.type === "select") && n.props.name === name)[0] ?? assert.fail(`Missing ${name}`);
const change = (v: ReactTestRenderer, name: string, value: string | boolean) => act(() => field(v, name).props.onChange({ target: { value, checked: value } }));

function environment() {
  const previous = { window: globalThis.window, fetch: globalThis.fetch };
  const listeners = new Set<unknown>();
  Object.defineProperty(globalThis, "window", { configurable: true, writable: true, value: { localStorage: { getItem: () => "editor-token" }, setTimeout, clearTimeout, addEventListener: (_: string, fn: unknown) => listeners.add(fn), removeEventListener: (_: string, fn: unknown) => listeners.delete(fn) } });
  const calls: Array<{ path: string; signal?: AbortSignal | null }> = [];
  let cap: unknown = capabilities(), status = 200;
  globalThis.fetch = async (input, init) => {
    assert.equal(new Headers(init?.headers).get("Authorization"), "Bearer editor-token");
    calls.push({ path: String(input), signal: init?.signal });
    return new Response(JSON.stringify(status === 200 ? { success: true, data: cap } : { success: false, error: { code: "TEST_REJECTED", message: "unavailable" } }), { status });
  };
  return { calls, listeners, setCap: (next: unknown) => { cap = next; }, setStatus: (next: number) => { status = next; }, restore: () => { Object.defineProperty(globalThis, "window", { configurable: true, writable: true, value: previous.window }); globalThis.fetch = previous.fetch; } };
}

test("schema 1 whole Candidate preserves nil, explicit zero, passive false and future fields without aliasing", () => {
  const c = wire(), before = structuredClone(c), e = exported();
  assert.deepEqual(validateNetworkDraft(c), []);
  assert.equal(inspectNetworkShape(c.network_services).valid, true);
  assert.deepEqual(e.candidate.network_services, c.network_services);
  const updated = replaceNetworkServices(e.candidate, { ...e.candidate.network_services!, enabled: true });
  updated.network_services!.routing!.policy.route_maps![0].entries![0].med = 200;
  assert.deepEqual(c, before);
  assert.equal(e.running.network_services!.routing!.policy.route_maps![0].entries![0].med, 0);
  assert.equal(e.candidate.network_services!.routing!.ospf!.interfaces![0].passive, false);
  assert.equal(e.candidate.network_services!.routing!.ospf!.interfaces![1].passive, null);
  const legacy = replaceNetworkServices(c, undefined);
  assert.equal(Object.hasOwn(legacy, "network_services"), false);
  assert.equal(Object.hasOwn(normalizeConfigExport({ running: legacy, candidate: legacy })!.candidate, "network_services"), false);
  assert.equal(replaceNetworkServices(c, null).network_services, null);
  const future = { ...c, network_services: { ...c.network_services, experimental: { option: [false, 0] } } };
  const parsed = normalizeConfigExport({ running: future, candidate: future });
  assert.ok(parsed); assert.deepEqual(parsed.candidate.network_services, future.network_services);
  assert.deepEqual(inspectNetworkShape(future.network_services).unknown, ["network_services.experimental"]);
  for (const bad of ["invalid", { schema: 1, enabled: "yes" }, { schema: 1, enabled: false, routing: { bgp: { neighbors: [null] } } }, { schema: 1, enabled: false, ha: { groups: "oops" } }]) {
    assert.equal(normalizeConfigExport({ running: c, candidate: { ...c, network_services: bad } }), null);
  }
});

test("reference options exclude MGMT and validate bounds, missing refs, IDs, CIDRs, duplicates and secret injection", () => {
  const c = wire();
  assert.ok(!referenceOptions("data-interfaces", c).some(x => x.value === "mgmt0"));
  assert.ok(!referenceOptions("local-addresses", c).some(x => x.value === "192.168.100.1"));
  assert.ok(!referenceOptions("routing-zones", c).some(x => x.value === "mgmt"));
  const cases: Array<[string, (c: NGFWConfig) => void]> = [
    ["max_paths", c => { c.network_services!.routing!.bgp!.max_paths = 9; }],
    ["remote_asn", c => { c.network_services!.routing!.bgp!.neighbors![0].remote_asn = 0; }],
    ["import_route_map", c => { c.network_services!.routing!.bgp!.neighbors![0].address_family.import_route_map = "gone"; }],
    ["interface_id", c => { c.network_services!.routing!.bgp!.neighbors![0].interface_id = "mgmt0"; }],
    ["auth_secret_ref", c => { c.network_services!.routing!.bgp!.neighbors![0].auth_secret_ref = "secret\nno router bgp"; }],
    ["reachable_prefixes", c => { c.network_services!.routing!.reachable_prefixes = ["203.0.113.9/24"]; }],
    ["neighbors[1]", c => { c.network_services!.routing!.bgp!.neighbors![1].id = "peer1"; }],
    ["id", c => { c.network_services!.ha!.groups![0].id = "ngfw_internal"; }],
    ["priority", c => { c.network_services!.ha!.groups![0].priority = 255; }],
    ["port", c => { c.network_services!.load_balancer!.services![0].port = 1.5; }],
  ];
  for (const [path, mutate] of cases) { const next = wire(); mutate(next); assert.ok(validateNetworkDraft(next).some(i => i.path.includes(path)), path); }
});

test("controlled editor changes one nested field and preserves all other M1-M5 fields", async () => {
  const original = wire(); let latest = structuredClone(original); let v!: ReactTestRenderer;
  const props = () => ({ candidate: latest, capabilities: capabilities(), onChange: (next: NGFWConfig) => { latest = next; v.update(<NetworkServicesEditor {...props()}/>); } });
  await act(async () => { v = create(<NetworkServicesEditor {...props()}/>); });
  try {
    change(v, "network_services.routing.bgp.neighbors[0].remote_asn", "65010");
    assert.deepEqual(latest, { ...original, network_services: { ...original.network_services, routing: { ...original.network_services!.routing, bgp: { ...original.network_services!.routing!.bgp, neighbors: [{ ...original.network_services!.routing!.bgp!.neighbors![0], remote_asn: 65010 }, original.network_services!.routing!.bgp!.neighbors![1]] } } } });
    assert.equal(latest.network_services!.routing!.policy.route_maps![0].entries![0].med, 0);
    change(v, "network_services.routing.ospf.interfaces[0].passive", "");
    assert.equal(Object.hasOwn(latest.network_services!.routing!.ospf!.interfaces![0], "passive"), false);
    act(() => button(v, "WAN").props.onClick());
    change(v, "network_services.wan.health_checks[0].port", "8443");
    act(() => button(v, "HAProxy").props.onClick());
    assert.match(text(v.root), /DELIVERY_ONLY/);
    change(v, "network_services.load_balancer.services[1].certificate_ref", "web@v2");
    act(() => button(v, "HA / VRRP").props.onClick());
    change(v, "network_services.ha.groups[0].priority", "120");
    assert.equal(latest.network_services!.ha!.groups![0].priority, 120);
    assert.deepEqual(original, wire());
    assert.deepEqual(latest.interfaces, original.interfaces);
  } finally { v.unmount(); }
});

test("absent M5 stays absent until explicit add; unsupported feature and schema cannot be enabled", async () => {
  let latest = replaceNetworkServices(wire(), undefined), writes = 0, v!: ReactTestRenderer;
  const partial = { ...capabilities(), supported: ["routing"] };
  const props = () => ({ candidate: latest, capabilities: partial, onChange: (next: NGFWConfig) => { latest = next; writes++; v.update(<NetworkServicesEditor {...props()}/>); } });
  await act(async () => { v = create(<NetworkServicesEditor {...props()}/>); });
  try {
    assert.equal(latest.network_services, undefined);
    act(() => button(v, "Thêm cấu hình M5").props.onClick());
    assert.deepEqual(latest.network_services, { schema: 1, enabled: false });
    act(() => button(v, "WAN").props.onClick());
    assert.ok(v.root.findAllByType("fieldset").some(n => n.props.disabled));
    act(() => button(v, "Cấu hình WAN").props.onClick());
    assert.equal(writes, 1); assert.equal(latest.network_services!.wan, undefined);
    act(() => button(v, "Routing").props.onClick());
    act(() => button(v, "Cấu hình Routing").props.onClick());
    assert.equal(latest.network_services!.routing!.enabled, false);
    assert.deepEqual(validateNetworkDraft(latest), []);
    await act(async () => v.update(<NetworkServicesEditor {...props()} capabilities={null}/>));
    change(v, "network_services.enabled", true); assert.equal(latest.network_services!.enabled, false);
    const future = replaceNetworkServices(latest, { schema: 2, enabled: true });
    await act(async () => v.update(<NetworkServicesEditor {...props()} candidate={future}/>));
    assert.match(text(v.root), /chưa hỗ trợ cấu trúc/); assert.equal(v.root.findAllByType("input").length, 0);
  } finally { v.unmount(); }
});

test("a failover-only engine offers FRR_FAILOVER and fences an ECMP Candidate", async () => {
  const candidate = wire(), caps = { ...capabilities(), limits: { wan_failover_only: 1 } };
  assert.equal(candidate.network_services!.wan!.mode, "FRR_ECMP");
  assert.equal(mutationSupported(caps, candidate.network_services), false);
  candidate.network_services!.wan!.mode = "";
  let updated: NGFWConfig | undefined, view!: ReactTestRenderer;
  await act(async () => { view = create(<NetworkServicesEditor candidate={candidate} capabilities={caps} onChange={next => { updated = next; }}/>); });
  try {
    act(() => button(view, "WAN").props.onClick());
    assert.deepEqual(field(view, "network_services.wan.mode").findAllByType("option").map(x => x.props.value), ["", "FRR_FAILOVER"]);
    change(view, "network_services.wan.mode", "FRR_ECMP");
    assert.equal(updated, undefined);
    change(view, "network_services.wan.mode", "FRR_FAILOVER");
    assert.equal(updated!.network_services!.wan!.mode, "FRR_FAILOVER");
  } finally { view.unmount(); }
});

test("JSON editor round-trip preserves unknown M5 fields and schema without enabling them", async () => {
  const c = wire() as NGFWConfig & { future?: unknown };
  c.future = { options: [0, false] };
  (c.network_services as unknown as Record<string, unknown>).future_option = { passive: false, counters: null };
  const e = normalizeConfigExport({ running: c, candidate: c }); assert.ok(e);
  let saved: NGFWConfig | undefined, v!: ReactTestRenderer;
  await act(async () => { v = create(<ConfigurationPage config={e} onBack={() => {}} onSave={async next => { saved = next; return true; }} onValidate={async () => true} onCommit={async () => true} onRollback={async () => true}/>); });
  try {
    const next = { ...e.candidate, max_sessions: 60000 };
    act(() => v.root.findByType("textarea").props.onChange({ target: { value: JSON.stringify(next) } }));
    await act(async () => button(v, "Lưu vào Candidate").props.onClick());
    assert.deepEqual(saved, JSON.parse(JSON.stringify(next))); assert.deepEqual(saved!.network_services, c.network_services);
  } finally { v.unmount(); }
});

test("M5 page preserves draft on config refresh/server error, merges current M1 fields and fences concurrent M5 edits", async () => {
  const env = environment(); let c = exported(), v!: ReactTestRenderer, saved: NGFWConfig | undefined, writes = 0, transactions = 0;
  const props = (): NetworkServicesPageProps => ({ config: c, token: "editor-token", onOpenAdvanced: () => {}, renderActions: p => <ConfigStatusBar {...p}/>, onSave: async (next, report) => { writes++; saved = next; report?.(new Error("M5_FIELD_INVALID network_services.routing.bgp.neighbors[0]: rejected")); return false; }, onValidate: async () => { transactions++; return true; }, onCommit: async () => { transactions++; return true; }, onRollback: async () => { transactions++; return true; } });
  try {
    await act(async () => { v = create(<NetworkServicesPage {...props()}/>); });
    change(v, "network_services.routing.router_id", "192.0.2.9");
    assert.equal(env.listeners.size, 1);
    c = structuredClone(c); c.candidate.max_sessions = 60000;
    (c.candidate as unknown as Record<string, unknown>).future = { retain: [0, false] };
    await act(async () => v.update(<NetworkServicesPage {...props()}/>));
    assert.equal(field(v, "network_services.routing.router_id").props.value, "192.0.2.9");
    await act(async () => button(v, "Validate").props.onClick());
    assert.equal(transactions, 0);
    await act(async () => button(v, "Lưu M5 vào Candidate").props.onClick());
    assert.equal(writes, 1); assert.equal(saved!.max_sessions, 60000);
    assert.deepEqual((saved as unknown as Record<string, unknown>).future, { retain: [0, false] });
    assert.match(text(v.root), /network_services.routing.bgp.neighbors\[0\]/);
    assert.equal(field(v, "network_services.routing.router_id").props.value, "192.0.2.9");
    c = structuredClone(c); c.candidate.network_services!.routing!.router_id = "192.0.2.20";
    await act(async () => v.update(<NetworkServicesPage {...props()}/>));
    assert.match(text(v.root), /Candidate M5 đã thay đổi trên máy chủ/);
    await act(async () => button(v, "Lưu M5 vào Candidate").props.onClick()); assert.equal(writes, 1);
    act(() => button(v, "Bỏ thay đổi và nạp lại Candidate").props.onClick());
    assert.equal(field(v, "network_services.routing.router_id").props.value, "192.0.2.20"); assert.equal(env.listeners.size, 0);
    assert.ok(env.calls.every(row => row.path === "/api/v1/network-services/capabilities"));
  } finally { if (v) await act(async () => v.unmount()); env.restore(); }
});

test("a lost capability, auth failure or changed support before save causes no Candidate PUT", async () => {
  for (const mode of ["readonly", "feature", "schema", "auth"] as const) {
    const env = environment(); let writes = 0, v!: ReactTestRenderer;
    const c = exported();
    try {
      await act(async () => { v = create(<NetworkServicesPage config={c} token="editor-token" renderActions={p => <ConfigStatusBar {...p}/>} onSave={async () => { writes++; return true; }} onValidate={async () => true} onCommit={async () => true} onRollback={async () => true} onOpenAdvanced={() => {}}/>); });
      change(v, "network_services.routing.router_id", "192.0.2.9");
      if (mode === "auth") env.setStatus(401);
      else env.setCap({ ...capabilities(), ...(mode === "readonly" ? { config_mutation_timeout_ms: 0 } : mode === "feature" ? { supported: ["routing"] } : { schema: 2 }) });
      await act(async () => button(v, "Lưu M5 vào Candidate").props.onClick());
      assert.equal(writes, 0, mode); assert.equal(env.calls.length, 2, "no retry");
      assert.equal(field(v, "network_services.routing.router_id").props.value, "192.0.2.9");
    } finally { if (v) await act(async () => v.unmount()); env.restore(); }
  }
});

test("capability decoder rejects malformed/inconsistent results and never equates availability with transaction support", async () => {
  const env = environment();
  try {
    for (const bad of [{}, { ...capabilities(), supported: ["routing", "routing"] }, { ...capabilities(), available: ["routing"] }, { ...capabilities(), probed: true, available: ["unknown"] }, { ...capabilities(), limits: { flows: -1 } }, { ...capabilities(), config_mutation_timeout_ms: 1 }]) {
      env.setCap(bad); await assert.rejects(fetchNetworkServicesCapabilities("editor-token"));
    }
    env.setCap({ ...capabilities(), config_mutation_timeout_ms: 0 });
    const readonly = await fetchNetworkServicesCapabilities("editor-token");
    assert.equal(mutationSupported(readonly, wire().network_services), false);
    assert.equal(mutationSupported(capabilities(), wire().network_services), true);
    env.setCap(capabilities());
    const abort = new AbortController(); await fetchNetworkServicesCapabilities("editor-token", abort.signal);
    assert.ok(env.calls.at(-1)!.signal);
  } finally { env.restore(); }
});

test("saving is single-flight and unmount cancels a pending capability preflight without a write", async () => {
  const env = environment(); let v!: ReactTestRenderer, writes = 0;
  try {
    await act(async () => { v = create(<NetworkServicesPage config={exported()} token="editor-token" renderActions={p => <ConfigStatusBar {...p}/>} onSave={async () => { writes++; return true; }} onValidate={async () => true} onCommit={async () => true} onRollback={async () => true} onOpenAdvanced={() => {}}/>); });
    change(v, "network_services.routing.router_id", "192.0.2.9");
    let resolve!: (response: Response) => void, signal: AbortSignal | null | undefined, requests = 0;
    globalThis.fetch = async (_input, init) => { requests++; signal = init?.signal; return new Promise<Response>(r => { resolve = r; }); };
    const save = button(v, "Lưu M5 vào Candidate").props.onClick;
    await act(async () => { save(); save(); });
    assert.equal(requests, 1); assert.equal(writes, 0); assert.ok(signal && !signal.aborted);
    await act(async () => v.unmount());
    assert.equal(signal?.aborted, true); assert.equal(env.listeners.size, 0);
    // Even a transport ignoring AbortSignal cannot write after late completion.
    await act(async () => resolve(new Response(JSON.stringify({ success: true, data: capabilities() }))));
    assert.equal(writes, 0);
  } finally { env.restore(); }
});

test("successful save still requires server Validate before Commit and refreshes the same Candidate workflow", async () => {
  const env = environment(); let c = exported(), v!: ReactTestRenderer;
  const calls: string[] = [];
  const props = (): NetworkServicesPageProps => ({ config: c, token: "editor-token", onOpenAdvanced: () => {}, renderActions: p => <ConfigStatusBar {...p}/>,
    onSave: async next => { calls.push("save"); c = { ...c, candidate: next, candidate_valid: false, candidate_validation_state: "STALE" }; v.update(<NetworkServicesPage {...props()}/>); return true; },
    onValidate: async () => { calls.push("validate"); c = { ...c, candidate_valid: true, candidate_validation_state: "VALID" }; v.update(<NetworkServicesPage {...props()}/>); return true; },
    onCommit: async () => { calls.push("commit"); c = { ...c, running: structuredClone(c.candidate), version: { ...c.version, version: 2 } }; v.update(<NetworkServicesPage {...props()}/>); return true; },
    onRollback: async () => { calls.push("rollback"); return true; },
  });
  try {
    await act(async () => { v = create(<NetworkServicesPage {...props()}/>); });
    change(v, "network_services.enabled", true);
    assert.equal(button(v, "Validate").props.disabled, true);
    await act(async () => button(v, "Lưu M5 vào Candidate").props.onClick());
    assert.deepEqual(calls, ["save"]); assert.equal(button(v, "Commit").props.disabled, true);
    await act(async () => button(v, "Commit").props.onClick()); assert.deepEqual(calls, ["save"]);
    await act(async () => button(v, "Validate").props.onClick()); assert.deepEqual(calls, ["save", "validate"]);
    assert.equal(button(v, "Commit").props.disabled, false);
    await act(async () => button(v, "Commit").props.onClick()); assert.deepEqual(calls, ["save", "validate", "commit"]);
    assert.equal(button(v, "Commit").props.disabled, true);
    assert.match(text(v.root), /v2/); assert.equal(env.listeners.size, 0);
  } finally { if (v) await act(async () => v.unmount()); env.restore(); }
});
