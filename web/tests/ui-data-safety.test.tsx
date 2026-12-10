import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import React from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import App, { SessionsPage } from "../src/App.tsx";
import { normalizeSessionPage } from "../src/runtimeData.ts";
import { counterChange, sessionSample } from "../src/sessionWatch.tsx";

const seed = JSON.parse(readFileSync(new URL("../../tests/integration/ui_live/d01_seed.json", import.meta.url), "utf8"));
const wireSession = (id: string) => ({ id, connection_type: "FORWARD", client_ip: "2001:db8::1", client_port: 45000,
  server_ip: "2001:db8::2", server_port: 443, application: id, application_available: true, decision: "DROP" });
const response = (data: unknown) => new Response(JSON.stringify({ success: true, data }), { status: 200 });

test("watch samples preserve partial counters and compute deltas only from two measured fields", () => {
  const previous = sessionSample(normalizeSessionPage({ items: [{ id: "partial", bytes_original: 0, packets_original: null }] })[0], 1);
  const current = sessionSample(normalizeSessionPage({ items: [{ id: "partial", bytes_original: 1024, packets_original: 0 }] })[0], 2);
  assert.equal(previous.availability?.bytesUp, true);
  assert.equal(previous.availability?.packetsUp, false);
  assert.equal(current.availability?.packetsUp, true);
  assert.equal(counterChange(current, previous, "bytesUp"), "+1.024");
  assert.equal(counterChange(current, previous, "packetsUp"), "—");
  assert.equal(counterChange(current, previous, "bytesDown"), "—");
});

function environment() {
  const previous = { window: globalThis.window, document: globalThis.document, fetch: globalThis.fetch, WebSocket: globalThis.WebSocket };
  const tokens = { A: randomUUID(), B: randomUUID() };
  const store = new Map([["ngfw.console.token", tokens.A]]);
  const timers = new Map<number, { fn: () => void; ms: number }>(); let timerId = 0;
  const define = (name: string, value: unknown) => Object.defineProperty(globalThis, name, { value, configurable: true, writable: true });
  define("window", {
    location: { hash: "#sessions", protocol: "http:", host: "fixture.invalid" },
    history: { state: null, replaceState() {}, pushState() {}, back() {} },
    localStorage: { getItem: (key: string) => store.get(key) ?? null, setItem: (key: string, value: string) => store.set(key, value), removeItem: (key: string) => store.delete(key) },
    setTimeout: (fn: () => void, ms: number) => { timers.set(++timerId, { fn, ms }); return timerId; }, clearTimeout: (id: number) => timers.delete(id),
    setInterval: () => ++timerId, clearInterval() {}, addEventListener() {}, removeEventListener() {}, confirm: () => false,
  });
  define("document", { hidden: true, addEventListener() {}, removeEventListener() {} });
  define("WebSocket", class { static CONNECTING = 0; static OPEN = 1; readyState = 1; close() {} });
  const pending = new Map<string, { resolve: (data: unknown) => void; reject: () => void; signal?: AbortSignal | null }>();
  const hold = new Set<string>();
  globalThis.fetch = async (url, init) => {
    const path = String(url).split("?")[0];
    const credential = new Headers(init?.headers).get("Authorization");
    const owner = credential === "Bearer " + tokens.A ? "A" : credential === "Bearer " + tokens.B ? "B" : "NONE";
    const key = `${owner}:${path}`;
    if (hold.has(key)) return new Promise<Response>((resolve, reject) => {
      // Intentionally ignore abort: generation guards must also survive a completion already queued by transport.
      pending.set(key, { resolve: data => resolve(response(data)), reject: () => reject(new Error("old transport failed")), signal: init?.signal });
    });
    if (path === "/api/v1/auth/me" || path === "/api/v1/users" && owner === "NONE") return new Response(JSON.stringify({ success: false, error: { code: "UNAUTHORIZED", message: "authentication required" } }), { status: 401 });
    if (path === "/api/v1/users") return response([]);
    if (path === "/api/v1/health") return response({ status: "healthy", components: {} });
    if (path === "/api/v1/config") return response({ running: seed, candidate: seed, version: { version: 220 } });
    if (path === "/api/v1/sessions") return response({ items: [wireSession(`DATA_${owner}`)] });
    if (path.startsWith("/api/v1/sessions/")) return response({ session: wireSession(decodeURIComponent(path.split("/").pop()!)) });
    if (path === "/api/v1/stats/system") return response({ active_sessions: 7, event_queue_dropped: 0 });
    if (path.includes("inspection")) return response({ enabled: false, status: "disabled", sources: {} });
    return response([]);
  };
  async function flush() {
    await act(async () => {
      for (const [id, timer] of [...timers]) if (timer.ms === 0) { timers.delete(id); timer.fn(); }
      await Promise.resolve(); await Promise.resolve();
    });
  }
  return { tokens, pending, hold, flush, restore() { for (const [key, value] of Object.entries(previous)) define(key, value); } };
}

for (const completion of ["success", "error"] as const) {
  test(`credential B can load while A is pending; old ${completion} and finally cannot replace B or unlock its request`, async () => {
    const env = environment(); let view!: ReactTestRenderer;
    try {
      await act(async () => { view = create(<App/>); }); await env.flush();
      assert.match(JSON.stringify(view.toJSON()), /DATA_A/);
      for (const label of ["A", "B"]) for (const path of ["/api/v1/sessions", "/api/v1/config"]) env.hold.add(`${label}:${path}`);
      const refresh = () => view.root.findByProps({ className: "top-actions" }).findAllByType("button").find(b => b.findAllByType("span").some(span => span.children.includes("Làm mới")))!;
      act(() => refresh().props.onClick());
      await env.flush(); assert.ok(env.pending.has("A:/api/v1/sessions"));
      act(() => view.root.findByProps({ className: "access-card" }).props.onClick());
      act(() => view.root.find(node => typeof node.type === "function" && node.type.name === "AccessModal").props.onToken(env.tokens.B));
      await env.flush();
      assert.ok(env.pending.has("B:/api/v1/sessions"), "B must not wait for A's loading lock");
      assert.ok(env.pending.has("B:/api/v1/config"), "B config must not wait for A's loading lock");
      assert.equal(env.pending.get("A:/api/v1/sessions")?.signal?.aborted, true);
      await act(async () => {
        for (const path of ["/api/v1/sessions", "/api/v1/config"]) {
          const old = env.pending.get(`A:${path}`)!;
          if (completion === "error") old.reject();
          else old.resolve(path.endsWith("sessions") ? { items: [wireSession("LATE_A")] } : { running: seed, candidate: { ...seed, max_sessions: 12345 }, version: { version: 999 } });
        }
      });
      assert.doesNotMatch(JSON.stringify(view.toJSON()), /LATE_A|DATA_A|old transport failed/);
      assert.equal(refresh().props.disabled, true, "A finally cannot clear B's pending spinner");
      await act(async () => {
        env.pending.get("B:/api/v1/sessions")!.resolve({ items: [wireSession("DATA_B")] });
        env.pending.get("B:/api/v1/config")!.resolve({ running: seed, candidate: seed, version: { version: 221 } });
      });
      assert.match(JSON.stringify(view.toJSON()), /DATA_B/);
      assert.doesNotMatch(JSON.stringify(view.toJSON()), /LATE_A|DATA_A|old transport failed/);
      assert.equal(refresh().props.disabled, undefined);
    } finally { if (view) act(() => view.unmount()); env.restore(); }
  });
}

test("late detail success/error cannot replace the newest selection or reopen a closed drawer", async () => {
  const env = environment(); let view!: ReactTestRenderer;
  const sessions = normalizeSessionPage({ items: [wireSession("DETAIL_A"), wireSession("DETAIL_B")] });
  try {
    for (const id of ["DETAIL_A", "DETAIL_B"]) env.hold.add(`A:/api/v1/sessions/${id}`);
    await act(async () => { view = create(<SessionsPage sessions={sessions} onTerminate={async () => false} onNeedAccess={() => {}}/>); });
    const open = (index: number) => view.root.findAllByProps({ title: "Xem chi tiết session" })[index].props.onClick({ stopPropagation() {} });
    act(() => open(0)); act(() => open(1));
    await act(async () => env.pending.get("A:/api/v1/sessions/DETAIL_B")!.resolve({ session: wireSession("DETAIL_B") }));
    await act(async () => env.pending.get("A:/api/v1/sessions/DETAIL_A")!.reject());
    const drawer = () => view.root.findAllByProps({ "aria-label": "Chi tiết session" });
    assert.ok(drawer()[0].findAllByType("strong").some(node => node.children.includes("DETAIL_B")));
    act(() => drawer()[0].findByProps({ "aria-label": "Đóng" }).props.onClick());
    assert.equal(drawer().length, 0);
    act(() => open(0));
    act(() => drawer()[0].findByProps({ "aria-label": "Đóng" }).props.onClick());
    assert.equal(drawer().length, 0, "close must hide a pending drawer immediately");
    await act(async () => env.pending.get("A:/api/v1/sessions/DETAIL_A")!.resolve({ session: wireSession("DETAIL_A") }));
    assert.equal(drawer().length, 0);
  } finally { if (view) act(() => view.unmount()); env.restore(); }
});

 test("resubmitting the same token retains a usable configuration", async () => {
  const env = environment(); let view!: ReactTestRenderer;
  try {
    window.location.hash = "#configuration";
    await act(async () => { view = create(<App/>); }); await env.flush();
    const config = () => view.root.find(n => typeof n.type === "function" && n.type.name === "ConfigurationPage").props.config;
    assert.ok(config());
    act(() => view.root.findByProps({ className: "access-card" }).props.onClick());
    act(() => view.root.find(n => typeof n.type === "function" && n.type.name === "AccessModal").props.onToken(env.tokens.A));
    await env.flush();
    assert.ok(config(), "same-token resubmission must not leave config null");
  } finally { if (view) act(() => view.unmount()); env.restore(); }
});

test("VIEWER controls deny policy toggles, deletion and session termination while OPERATOR keeps allowed actions", async () => {
  for (const role of ["VIEWER", "OPERATOR"]) {
    const env = environment(); let view!: ReactTestRenderer;
    const originalFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => String(url).split("?")[0] === "/api/v1/auth/me"
      ? response({ id: "role-test", username: "role-test", role, enabled: true }) : originalFetch(url, init);
    try {
      await act(async () => { view = create(<App/>); }); await env.flush();
      assert.equal(view.root.findAllByType("button").find(b => b.props.title === "Kết thúc session")?.props.disabled, role === "VIEWER");
      const nav = view.root.findByType("nav");
      act(() => nav.findAllByType("button").find(b => b.findAllByType("span").some(span => span.children.includes("Chính sách")))!.props.onClick());
      await env.flush();
      const toggles = view.root.findAllByType("button").filter(b => ["Bật policy", "Tắt policy"].includes(b.props["aria-label"]));
      assert.ok(toggles.length > 0);
      for (const b of toggles) assert.equal(b.props.disabled, role === "VIEWER");
      const deletes = view.root.findAllByType("button").filter(b => b.props.title === "Xóa");
      assert.ok(deletes.length > 0);
      for (const b of deletes) assert.equal(b.props.disabled, role === "VIEWER");
    } finally { if (view) act(() => view.unmount()); env.restore(); }
  }
});

test("unsaved JSON draft survives navigation but cannot survive a credential change", async () => {
  const env = environment(); let view!: ReactTestRenderer;
  try {
    await act(async () => { view = create(<App/>); }); await env.flush();
    const navigate = async (label: string) => {
      act(() => view.root.findAllByType("nav")[0].findAllByType("button").find(b => b.findAllByType("span").some(span => span.children.includes(label)))!.props.onClick());
      await env.flush();
    };
    await navigate("Cấu hình");
    const editor = () => view.root.findByProps({ "aria-label": "Candidate configuration JSON" });
    const draft = JSON.parse(editor().props.value); draft.policies[0].name = "UNSAVED_ONLY_FOR_A";
    act(() => editor().props.onChange({ target: { value: JSON.stringify(draft) } }));
    await navigate("Sessions"); await navigate("Cấu hình");
    assert.match(editor().props.value, /UNSAVED_ONLY_FOR_A/);
    act(() => view.root.findByProps({ className: "access-card" }).props.onClick());
    act(() => view.root.find(node => typeof node.type === "function" && node.type.name === "AccessModal").props.onToken(env.tokens.B));
    await env.flush();
    assert.doesNotMatch(editor().props.value, /UNSAVED_ONLY_FOR_A/);
  } finally { if (view) act(() => view.unmount()); env.restore(); }
});
