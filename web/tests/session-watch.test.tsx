import assert from "node:assert/strict";
import test from "node:test";
import React from "react";
import { act, create, type ReactTestInstance } from "react-test-renderer";
import { SessionWatch } from "../src/sessionWatch.tsx";
import { EventsPanel } from "../src/eventViewer.tsx";
import type { EventMonitor } from "../src/useEventFeed.ts";

const content = (node: ReactTestInstance): string => node.children.map(c => typeof c === "string" ? c : content(c)).join("");

test("selected session keeps two samples, pauses reads, retains last data on failure and stops on 404", async () => {
  const before = { window: globalThis.window, document: globalThis.document, fetch: globalThis.fetch };
  const timers = new Map<number, { fn: () => void; ms: number }>(); let sequence = 0, bytes = 1000, code = 200, reads = 0, stall = false;
  let lastSignal: AbortSignal | undefined;
  const define = (key: string, value: unknown) => Object.defineProperty(globalThis, key, { value, configurable: true, writable: true });
  define("window", { localStorage: { getItem: () => "test-token" }, setTimeout: (fn: () => void, ms: number) => { timers.set(++sequence, { fn, ms }); return sequence; }, clearTimeout: (id: number) => timers.delete(id) });
  define("document", { hidden: false });
  define("fetch", async (path: string, init: RequestInit) => {
    reads++; lastSignal = init.signal ?? undefined;
    assert.ok(path.startsWith("/api/v1/sessions/sess-A/updates?after="));
    assert.equal(new Headers(init.headers).get("Authorization"), "Bearer test-token");
    if (stall) await new Promise<void>(resolve => init.signal?.addEventListener("abort", () => resolve(), { once: true }));
    return new Response(JSON.stringify(code === 200 ? { success: true, data: { session_id: "sess-A", stream_id: "watch-A", snapshot_time: new Date().toISOString(), retention_seconds: 10, items: [], next_sequence: 0, session: { session_id: "sess-A", state: "ESTABLISHED", bytes_original: bytes, packets_original: 10, bytes_reply: bytes * 2 } } } : { success: false, error: { code: "NOT_FOUND", message: "gone" } }), { status: code });
  });
  let view!: ReturnType<typeof create>;
  const tick = async () => { const timer = [...timers].find(([, t]) => t.ms === 5000); assert.ok(timer); timers.delete(timer[0]); await act(async () => timer[1].fn()); };
  const button = (label: string) => view.root.findAllByType("button").find(b => content(b) === label)!;
  try {
    await act(async () => { view = create(<SessionWatch sessionID="sess-A" onStop={() => {}}/>); });
    assert.match(content(view.root), /1\.000/);
    bytes = 2000; await tick();
    assert.match(content(view.root), /1\.000/); assert.match(content(view.root), /2\.000/); assert.match(content(view.root), /\+1\.000/);
    bytes = 3500; await tick();
    assert.doesNotMatch(content(view.root), /1\.000/); assert.match(content(view.root), /3\.500/); assert.match(content(view.root), /\+1\.500/);
    await act(async () => button("Tạm dừng theo dõi").props.onClick());
    assert.equal(timers.size, 0);
    const pausedReads = reads;
    await act(async () => button("Tiếp tục theo dõi").props.onClick());
    assert.equal(reads, pausedReads + 1);
    code = 503; await tick(); assert.match(content(view.root), /3\.500/); assert.match(content(view.root), /Đọc bị lỗi/);
    code = 404; await tick(); assert.match(content(view.root), /không còn trong bảng/); assert.match(content(view.root), /3\.500/); assert.equal(timers.size, 0);
    code = 200; bytes = 6000; stall = true;
    await act(async () => button("Đọc lại session").props.onClick());
    await act(async () => button("Tạm dừng theo dõi").props.onClick());
    assert.equal(lastSignal?.aborted, true);
    assert.doesNotMatch(content(view.root), /6\.000/);
    assert.equal(timers.size, 0);
  } finally {
    if (view) await act(async () => view.unmount());
    for (const [key, value] of Object.entries(before)) define(key, value);
  }
});

test("follow route uses an exact session filter and updates health fields without adding events", async () => {
  const monitor: EventMonitor = { events: ["sess-A", "sess-B"].map((id, i) => ({ event_id: String(i), timestamp: "2026-11-13T09:00:00Z", session_id: id, feed: "runtime", event_class: "runtime", category: "SessionCreated", detector: "SESSION_ENGINE", severity: "UNKNOWN", confidence: 0 })), sources: { runtime: {}, security: {}, request: {} }, loading: false, refresh: async () => {} };
  // Server rendering does not start snapshot requests; the hook is exercised above.
  const { renderToStaticMarkup } = await import("react-dom/server");
  const render = (status: string) => renderToStaticMarkup(<EventsPanel monitor={monitor} sessionID="sess-A" health={{ status, components: {} }} onBlock={async () => false}/>);
  const html = render("healthy");
  assert.match(html, /Theo dõi session/); assert.match(html, /Gồm Session ID: sess-A/); assert.match(html, /1 phù hợp/); assert.match(html, /HEALTHY/);
  assert.doesNotMatch(html, /sess-B/);
  assert.match(render("degraded"), /DEGRADED/); assert.equal(monitor.events.length, 2);
});

test("temporary update rows expire while paused and a reset watch cannot reuse old samples", async () => {
  const before = { window: globalThis.window, document: globalThis.document, fetch: globalThis.fetch }, oldNow = Date.now;
  let now = Date.parse("2026-11-13T10:00:00Z"), reads = 0, sequence = 0;
  const timers = new Map<number, { fn: () => void; ms: number }>();
  const define = (key: string, value: unknown) => Object.defineProperty(globalThis, key, { value, configurable: true, writable: true });
  Date.now = () => now;
  define("window", { localStorage: { getItem: () => "test" }, setTimeout: (fn: () => void, ms: number) => { timers.set(++sequence, { fn, ms }); return sequence; }, clearTimeout: (id: number) => timers.delete(id) });
  define("document", { hidden: false });
  define("fetch", async () => {
    reads++;
    return new Response(JSON.stringify({ success: true, data: { session_id: "sess-A", stream_id: reads > 2 ? "B" : "A", retention_seconds: 10, snapshot_time: new Date(now).toISOString(), next_sequence: reads === 2 ? 1 : 0,
      session: { session_id: "sess-A", bytes_original: reads > 2 ? 3000 : reads === 2 ? 2000 : 1000 },
      items: reads === 2 ? [{ sequence: 1, observed_at: new Date(now).toISOString(), changes: { bytes_original: "2000" } }] : [] } }));
  });
  let view!: ReturnType<typeof create>;
  const button = (label: string) => view.root.findAllByType("button").find(b => content(b) === label)!;
  const tick = async (ms: number) => { const timer = [...timers].find(([, t]) => t.ms === ms); assert.ok(timer); timers.delete(timer[0]); await act(async () => timer[1].fn()); };
  try {
    await act(async () => { view = create(<SessionWatch sessionID="sess-A" onStop={() => {}}/>); });
    now += 5000; await tick(5000);
    assert.match(content(view.root.findByProps({ "aria-label": "Cập nhật còn hạn" })), /1 cập nhật còn hạn/);
    await act(async () => button("Tạm dừng theo dõi").props.onClick());
    now += 10000; await tick(10000);
    assert.equal(reads, 2);
    assert.match(content(view.root.findByProps({ "aria-label": "Cập nhật còn hạn" })), /0 cập nhật còn hạn/);
    assert.match(content(view.root), /2\.000/); // Current snapshot is not an expiring event.
    await act(async () => button("Tiếp tục theo dõi").props.onClick());
    assert.equal(reads, 4); // Reset cursor is re-read from zero.
    assert.doesNotMatch(content(view.root), /2\.000/); assert.match(content(view.root), /3\.000/);
  } finally {
    if (view) await act(async () => view.unmount()); Date.now = oldNow;
    for (const [key, value] of Object.entries(before)) define(key, value);
  }
});
