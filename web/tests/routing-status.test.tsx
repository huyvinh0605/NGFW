import assert from "node:assert/strict";
import test from "node:test";
import React from "react";
import { act, create } from "react-test-renderer";
import { RoutingStatusPanel } from "../src/networkServices/RoutingStatusPanel.tsx";
import { WANStatusPanel } from "../src/networkServices/WANStatusPanel.tsx";
import { DeliveryStatusPanel } from "../src/networkServices/DeliveryStatusPanel.tsx";
import { validateRoutingStatus } from "../src/networkServices/routingStatus.ts";

const page = () => ({ schema: 1, subsystem: "routing", generation: 7, snapshot_id: "a".repeat(64), snapshot_time: new Date().toISOString(), status: { configured: true, reachable: true, applied: true, operational: false, state: "DEGRADED", reason_code: "M5_PEER_NOT_READY" }, items: [{ kind: "ospf_neighbor", ospf_neighbor: { id: "peer/wan", generation: 7, observed_at: new Date().toISOString(), stale: false, reason: "", router_id: "192.0.2.1", address: "192.0.2.1", interface_id: "wan", area: "0.0.0.0", state: "Init", dead_remaining_ms: 3000, uptime_seconds: 2 } }], has_more: false, truncated: false });

test("VRRP status masks MASTER and VIP proof when the observation expires", async () => {
  const oldWindow = globalThis.window, oldFetch = globalThis.fetch;
  Object.defineProperty(globalThis, "window", { configurable: true, value: { localStorage: { getItem: () => "t" }, setTimeout, clearTimeout } });
  let root: ReturnType<typeof create> | undefined;
  try {
    for (const stale of [false, true]) {
      const now = new Date(Date.now() - (stale ? 6000 : 0)).toISOString();
      const p = { ...page(), subsystem: "ha", snapshot_time: now, items: [{ kind: "vrrp_group", vrrp_group: {
        id: "edge", generation: 7, observed_at: now, stale: false, reason: "",
        interface_id: "wan", vrid: 51, priority: 100, state: "MASTER", addresses: ["192.0.2.254/24"],
        vip_present: true, last_transition: now, evidence_source: "JSON_KERNEL",
      } }] };
      globalThis.fetch = async (url, req) => {
        assert.match(String(url), /subsystem=ha&view=groups/);
        assert.equal(req?.method ?? "GET", "GET");
        return new Response(JSON.stringify({ success: true, data: p }), { headers: { "Content-Type": "application/json" } });
      };
      await act(async () => { root = create(<DeliveryStatusPanel subsystem="ha" token="t" generation={7}/>); await new Promise(resolve => setImmediate(resolve)); });
      const shown = JSON.stringify(root!.toJSON());
      assert.equal(shown.includes("MASTER"), !stale, shown);
      assert.equal(shown.includes("UNKNOWN"), stale, shown);
      await act(async () => root!.unmount()); root = undefined;
    }
  } finally {
    if (root) await act(async () => root!.unmount());
    Object.defineProperty(globalThis, "window", { configurable: true, value: oldWindow });
    globalThis.fetch = oldFetch;
  }
});

test("WAN panel reads cached status and only confirms fresh, generation-matched FIB selection", async () => {
  const oldWindow = globalThis.window, oldFetch = globalThis.fetch;
  Object.defineProperty(globalThis, "window", { configurable: true, value: { localStorage: { getItem: () => "t" }, setTimeout, clearTimeout } });
  let root: ReturnType<typeof create> | undefined;
  try {
    for (const [generation, age, confirmation] of [[7, 0, "203.0.113.0/24"], [7, 11000, "Chưa xác nhận"], [6, 0, "chưa có dữ liệu hợp lệ"]] as const) {
      const snapshotTime = new Date(Date.now() - age).toISOString();
      const p = { ...page(), subsystem: "wan", snapshot_time: snapshotTime, generation, items: [{ kind: "wan_path", wan_path: {
        id: "backup", generation, observed_at: snapshotTime, stale: false, reason: "", interface_id: "wan2",
        neighbor_id: "peer2", bgp_state: "Established", bfd_state: "UP", probe_state: "DISABLED", probe_reason: "",
        selected: true, selection_known: true, selected_prefixes: ["203.0.113.0/24"], last_transition: snapshotTime,
      } }] };
      globalThis.fetch = async (input, init) => {
        assert.match(String(input), /subsystem=wan&view=paths$/);
        assert.equal(init?.method ?? "GET", "GET");
        assert.equal(new Headers(init?.headers).get("Authorization"), "Bearer t");
        return new Response(JSON.stringify({ success: true, data: p }), { headers: { "Content-Type": "application/json" } });
      };
      await act(async () => { root = create(<WANStatusPanel token="t" generation={7}/>); await new Promise(resolve => setImmediate(resolve)); });
      const rendered = JSON.stringify(root!.toJSON());
      assert.ok(rendered.includes(confirmation), rendered);
      assert.equal(rendered.includes("203.0.113.0/24"), confirmation === "203.0.113.0/24");
      await act(async () => root!.unmount()); root = undefined;
    }
  } finally {
    if (root) await act(async () => root!.unmount());
    Object.defineProperty(globalThis, "window", { configurable: true, value: oldWindow });
    globalThis.fetch = oldFetch;
  }
});

test("routing status rejects generation/schema/kind and partial pagination mismatches", () => {
  const p = page(); p.items[0].ospf_neighbor.observed_at = p.snapshot_time;
  assert.equal(validateRoutingStatus(p, "ospf-neighbors", 7).status.state, "DEGRADED");
  for (const bad of [{ ...p, generation: 6 }, { ...p, schema: 2 }, { ...p, has_more: true }, { ...p, items: [{ kind: "route", route: p.items[0].ospf_neighbor }] }, { ...p, status: { ...p.status, state: "HEALTHY" } }]) {
    assert.throws(() => validateRoutingStatus(bad, "ospf-neighbors", 7));
  }
  assert.throws(() => validateRoutingStatus(p, "bgp-accepted", 7));
});

test("routing view reads are GET-only, carry peer identity and cancel on view/unmount", async () => {
  const oldWindow = globalThis.window, oldFetch = globalThis.fetch;
  Object.defineProperty(globalThis, "window", { configurable: true, value: { localStorage: { getItem: () => "t" }, setTimeout, clearTimeout } });
  const requests: Array<{ path: string; signal?: AbortSignal | null }> = [];
  globalThis.fetch = async (input, init) => {
    assert.equal(init?.method ?? "GET", "GET");
    assert.equal(new Headers(init?.headers).get("Authorization"), "Bearer t");
    requests.push({ path: String(input), signal: init?.signal });
    return new Promise<Response>(() => {}); // Keep reads in flight to exercise cancellation.
  };
  let root: ReturnType<typeof create> | undefined;
  try {
    await act(async () => { root = create(<RoutingStatusPanel token="t" generation={7} peers={["peerA", "peerB"]}/>); });
    assert.match(requests[0].path, /view=ospf-neighbors/);
    const firstSignal = requests[0].signal;
    await act(async () => { root!.root.findByProps({ "aria-label": "Routing view" }).props.onChange({ target: { value: "bgp-advertised" } }); });
    assert.equal(firstSignal?.aborted, true);
    assert.match(requests.at(-1)!.path, /filter=peerA/);
    await act(async () => { root!.root.findByProps({ "aria-label": "Routing peer" }).props.onChange({ target: { value: "peerB" } }); });
    assert.match(requests.at(-1)!.path, /filter=peerB/);
    const last = requests.at(-1)!.signal;
    await act(async () => root!.unmount()); root = undefined;
    assert.equal(last?.aborted, true);
  } finally {
    if (root) await act(async () => root!.unmount());
    Object.defineProperty(globalThis, "window", { configurable: true, value: oldWindow });
    globalThis.fetch = oldFetch;
  }
});

test("routing freshness tolerates subsecond clock skew but rejects old or future data", async () => {
  const oldWindow = globalThis.window, oldFetch = globalThis.fetch;
  Object.defineProperty(globalThis, "window", { configurable: true, value: { localStorage: { getItem: () => "t" }, setTimeout, clearTimeout } });
  let root: ReturnType<typeof create> | undefined;
  try {
    for (const [offset, reportedStale, expectedStale] of [[500, false, false], [5000, false, true], [-11000, false, true], [0, true, true]] as const) {
      const p = page(); p.snapshot_time = new Date(Date.now() + offset).toISOString();
      p.items[0].ospf_neighbor.observed_at = p.snapshot_time; p.items[0].ospf_neighbor.stale = reportedStale;
      globalThis.fetch = async () => new Response(JSON.stringify({ success: true, data: p }), { headers: { "Content-Type": "application/json" } });
      await act(async () => { root = create(<RoutingStatusPanel token="t" generation={7} peers={[]}/>); await new Promise(resolve => setImmediate(resolve)); });
      assert.equal(JSON.stringify(root!.toJSON()).includes("UNKNOWN · dữ liệu cũ"), expectedStale);
      await act(async () => root!.unmount()); root = undefined;
    }
  } finally {
    if (root) await act(async () => root!.unmount());
    Object.defineProperty(globalThis, "window", { configurable: true, value: oldWindow }); globalThis.fetch = oldFetch;
  }
});
