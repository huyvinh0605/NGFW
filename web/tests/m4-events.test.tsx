import assert from "node:assert/strict";
import test from "node:test";
import React from "react";
import { act, create, type ReactTestInstance } from "react-test-renderer";
import { renderToStaticMarkup } from "react-dom/server";
import { defaultQuery, eventCounts, eventCSV, eventTitle, filterEvents, needsAttention, requestPage, requestSeverity, runtimePage } from "../src/eventData.ts";
import { columnFilter, columnText } from "../src/eventColumns.ts";
import { EventDetails, EventsPanel } from "../src/eventViewer.tsx";
import type { EventMonitor } from "../src/useEventFeed.ts";

const at = "2026-11-22T09:00:00Z";
const request = {
  event_id: "decision-1", sequence: 1, observed_at: at, expires_at: "2026-11-23T09:00:00Z",
  context: { request_id: "request-1", connection_id: "connection-1", method: "GET", scheme: "https", path: "/search?token=SECRET", body: "PRIVATE" },
  connection: { source_ip: "192.0.2.1", source_port: 51000, destination_ip: "10.20.0.10", destination_port: 19443, protocol: "tcp", tls_action: "DECRYPT" },
  inspection: { completed: true, coverage: "COMPLETE", ruleset_id: "m4-builtin-v1", alerts: [{ detector: "suricata", signature_id: "9904001", message: "NGFW M4 lab SQLi UNION SELECT", severity: "3", action: "allowed", src_ip: "SYNTHETIC" }] },
  decision: { verdict: "BLOCK", reason_code: "GATE_SIGNATURE_BLOCK", http_status: 403, policy_id: "demo-wan-dmz-https-m4" },
};
const decoded = () => requestPage({ items: [request], next_sequence: 1 }).items[0];
const content = (node: ReactTestInstance): string => node.children.map(c => typeof c === "string" ? c : content(c)).join("");

test("M4 normalizes inverse numeric Suricata priority and named severities without inflating danger", () => {
  for (const [raw, level] of [["1", "HIGH"], [2, "MEDIUM"], ["3", "LOW"], [4, "INFO"], ["high", "HIGH"], ["CRITICAL", "CRITICAL"], [0, "UNKNOWN"], [null, "UNKNOWN"], ["invalid", "UNKNOWN"]]) {
    assert.equal(requestSeverity(raw), level);
  }
  const event = decoded();
  assert.equal(event.severity, "LOW");
  assert.equal(event.request?.alerts?.[0].priority, 3);
  assert.equal(event.request?.alerts?.[0].action, "allowed");
  assert.equal(event.verdict, "BLOCK");
  assert.ok(needsAttention(event));
  assert.equal(filterEvents([event], defaultQuery, Date.parse(at)).length, 1);
  assert.equal(filterEvents([event], { ...defaultQuery, severity: "HIGH" }, Date.parse(at)).length, 0);
  assert.equal(eventTitle(event), "NGFW M4 lab SQLi UNION SELECT");
});

test("M4 uses real engine tuple for filters and CSV; never takes worker synthetic addresses or raw payload", () => {
  const event = decoded();
  assert.equal(event.source_ip, "192.0.2.1");
  assert.equal(event.destination_port, 19443);
  assert.equal(columnText(event, "capture"), "M4 · request");
  assert.deepEqual(columnFilter(event, "destination_port"), { field: "destination_port", value: "19443" });
  assert.equal(filterEvents([event], { ...defaultQuery, query: "SQLi" }, Date.parse(at)).length, 1);
  assert.equal(filterEvents([event], { ...defaultQuery, filters: [{ field: "source_ip", value: "192.0.2.1", exclude: false }] }, Date.parse(at)).length, 1);
  const csv = eventCSV([event]);
  assert.match(csv, /192\.0\.2\.1/); assert.match(csv, /19443/); assert.match(csv, /LOW/);
  assert.doesNotMatch(JSON.stringify(event) + csv, /SECRET|PRIVATE|SYNTHETIC/);
  const legacy = requestPage({ items: [{ ...request, connection: undefined }], next_sequence: 1 }).items[0];
  assert.equal(legacy.source_ip, undefined); assert.equal(legacy.destination_port, undefined);
});

test("M4 picks maximum normalized severity across alerts, preserves missing severity and limits details", () => {
  const mixed = requestPage({ items: [{ ...request, inspection: { ...request.inspection, alerts: ["3", "1", "2", "4", "CRITICAL"].map(severity => ({ severity })) } }], next_sequence: 1 }).items[0];
  assert.equal(mixed.severity, "HIGH"); assert.equal(mixed.request?.alerts?.length, 4);
  const unknown = requestPage({ items: [{ ...request, inspection: { ...request.inspection, alerts: [{ signature_id: "9904001" }] } }], next_sequence: 1 }).items[0];
  assert.equal(unknown.severity, "UNKNOWN");
});

test("M4 drawer explains rule priority, engine request block, TLS action and independently retained tuple", () => {
  const html = renderToStaticMarkup(<EventDetails event={decoded()} onClose={() => {}} onFilter={() => {}} onContext={() => {}} onBlock={async () => true}/>);
  for (const value of ["9904001", "LOW", "Suricata priority gốc", "NGFW M4 lab SQLi UNION SELECT", "DECRYPT", "192.0.2.1:51000", "10.20.0.10:19443", "403", "REQUEST", "Hết hạn tại nguồn", "m4-builtin-v1"]) assert.ok(html.includes(value), value);
  assert.doesNotMatch(html, /SECRET|PRIVATE|SYNTHETIC|Capture mode|Packet verdict/);
  assert.match(html, /không phải điểm rủi ro ML/);
});

test("23 runtime rows are distinguishable from alerts; switching the existing selector reveals all rows", async () => {
  const runtime = runtimePage({ items: Array.from({ length: 23 }, (_, i) => ({ sequence: i + 1, timestamp: at, kind: i === 0 ? "RequestGateDecision" : "SessionClosed", reason: i === 0 ? "GATE_SIGNATURE_BLOCK" : "closed", event_id: "missing-evidence", session_id: `s${i}` })), next_sequence: 23 }).items;
  assert.deepEqual(eventCounts(runtime), { runtime: 23, security: 0, request: 0, attention: 0, unresolvedM4Blocks: 1 });
  assert.equal(eventCounts([...runtime, { ...decoded(), event_id: "missing-evidence" }]).unresolvedM4Blocks, 0);
  const monitor: EventMonitor = { events: runtime, sources: { runtime: {}, security: {}, request: {} }, loading: false, refresh: async () => {} };
  let view!: ReturnType<typeof create>;
  try {
    await act(async () => { view = create(<EventsPanel monitor={monitor} onBlock={async () => true}/>); });
    const html = content(view.root);
    assert.match(html, /0 cần chú ý/); assert.match(html, /log runtime \/ policy/); assert.match(html, /tham chiếu chặn M4/);
    assert.equal(view.root.findAllByType("tr").filter(r => r.props.className?.includes("clickable-row")).length, 0);
    await act(async () => view.root.findByProps({ "aria-label": "Chế độ sự kiện" }).props.onChange({ target: { value: "runtime" } }));
    assert.equal(view.root.findAllByType("tr").filter(r => r.props.className?.includes("clickable-row")).length, 23);
    // A fresh M4 alert appears by default, while runtime references are not duplicated as attacks.
    await act(async () => view.root.findByProps({ "aria-label": "Chế độ sự kiện" }).props.onChange({ target: { value: "alerts" } }));
    const resume = view.root.findAllByType("button").find(b => b.children.some(c => typeof c === "string" && c.startsWith("Tiếp tục cập nhật")))!;
    await act(async () => resume.props.onClick());
    await act(async () => view.update(<EventsPanel monitor={{ ...monitor, events: [...runtime, decoded()] }} onBlock={async () => true}/>));
    assert.equal(view.root.findAllByType("tr").filter(r => r.props.className?.includes("clickable-row")).length, 1);
  } finally { view?.unmount(); }
});
