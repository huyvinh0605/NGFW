import assert from "node:assert/strict";
import test from "node:test";
import {
  normalizeEventPage,
  normalizeSessionDetail,
  normalizeSession,
  normalizeSessionPage,
  normalizeStats,
} from "../src/runtimeData.ts";

test("classifies M2 lifecycle events without calling them threat detections", () => {
  const events = normalizeEventPage({
    items: [
      { sequence: 42, kind: "SessionCreated", session_id: "s-1", timestamp: "2026-09-17T10:00:00Z" },
      { sequence: 43, kind: "SessionInvalidated", session_id: "s-1", timestamp: "2026-09-17T10:01:00Z" },
      null,
      "malformed",
    ],
  });

  assert.equal(events.length, 2);
  assert.equal(events[0].event_id, "42");
  assert.equal(events[0].severity, "INFO");
  assert.equal(events[0].detector, "SESSION_ENGINE");
  assert.equal(events[0].event_class, "runtime");
  assert.equal(events[1].severity, "INFO");
  assert.equal(events[1].event_class, "policy");
  assert.equal(events[1].metadata?.kind, "SessionInvalidated");
});

test("normalizes runtime stats and tolerates missing optional counters", () => {
  const stats = normalizeStats({ active_sessions: "7", event_drops: 3, applications: null });
  assert.equal(stats.active_sessions, 7);
  assert.equal(stats.event_queue_dropped, 3);
  assert.deepEqual(stats.applications, {});
  assert.equal(stats.blocked_sessions, 0);
});

test("maps runtime tuples and supplies an unavailable context when M2 returns null", () => {
  const sessions = normalizeSessionPage({
    items: [{
      session_id: "s-1",
      original_tuple: { src_ip: "192.168.10.10", src_port: 50000, dst_ip: "203.0.113.10", dst_port: 443, protocol: 6 },
      reply_tuple: { src_ip: "203.0.113.10", src_port: 443, dst_ip: "192.168.10.10", dst_port: 50000, protocol: 6 },
      translated_tuple: { src_ip: "192.0.2.2", src_port: 41000, dst_ip: "203.0.113.10", dst_port: 443, protocol: 6 },
      state: "ESTABLISHED",
      cache_state: "CACHED",
      quality: { missing_fields: ["counters"] },
    }, 7],
  });

  assert.equal(sessions.length, 1);
  assert.equal(sessions[0].id, "s-1");
  assert.equal(sessions[0].protocol, "tcp");
  assert.equal(sessions[0].original_tuple?.src_ip, "192.168.10.10");
  assert.equal(sessions[0].translated_tuple?.src_ip, "192.0.2.2");
  assert.equal(sessions[0].decision_status, "UNAVAILABLE");
  assert.equal(sessions[0].counters_available, false);
  assert.equal(sessions[0].fast_path_eligible, false);
  assert.equal(sessions[0].path_classification, "UNAVAILABLE");
  assert.equal(sessions[0].application, "Unavailable");
  assert.equal(sessions[0].application_available, false);
  assert.equal(sessions[0].risk_available, false);

  const detail = normalizeSessionDetail({ session: sessions[0], security_context: null });
  assert.ok(detail);
  assert.equal(detail.security_context.session_id, "s-1");
  assert.equal(detail.security_context.ml.available, false);
  assert.equal(detail.security_context.tls.available, false);
});

test("preserves measured zero counters and only reports a verified kernel fast path", () => {
  const sessions = normalizeSessionPage({ items: [{
    session_id: "s-2",
    original_tuple: { src_ip: "192.168.10.20", src_port: 51000, dst_ip: "203.0.113.10", dst_port: 443, protocol: 6 },
    packets_original: 0,
    bytes_original: 0,
    packets_reply: 0,
    bytes_reply: 0,
    quality: { missing_fields: [] },
    decision: "ALLOW",
    cache_state: "CACHED",
    kernel_cache_verified: true,
  }] });
  assert.equal(sessions[0].counters_available, true, "zero can be a measured value");
  assert.equal(sessions[0].decision_status, "EVALUATED");
  assert.equal(sessions[0].path_classification, "FAST");
});

test("does not expose an invalidated cached allow as the current decision", () => {
  const sessions = normalizeSessionPage({ items: [{
    session_id: "s-3",
    original_tuple: { src_ip: "192.168.10.30", src_port: 52000, dst_ip: "203.0.113.10", dst_port: 443, protocol: 6 },
    decision: "ALLOW",
    effective_decision: "ALLOW",
    cache_state: "INVALIDATED",
    invalidation_reason: "policy generation changed",
  }] });
  assert.equal(sessions[0].decision, "");
  assert.equal(sessions[0].decision_status, "INVALIDATED");
  assert.equal(sessions[0].decision_reason, "policy generation changed");
});

test("preserves an explicit revoked DROP while the decision cache is invalidated", () => {
  const sessions = normalizeSessionPage({ items: [{
    session_id: "s-4",
    original_tuple: { src_ip: "192.168.10.40", src_port: 53000, dst_ip: "203.0.113.10", dst_port: 443, protocol: 6 },
    decision: "DROP",
    effective_decision: "DROP",
    cache_state: "INVALIDATED",
    revoked: true,
  }] });
  assert.equal(sessions[0].revoked, true);
  assert.equal(sessions[0].decision, "DROP");
  assert.equal(sessions[0].decision_status, "EVALUATED");
});

test("null, invalid and missing observations cannot become measured risk/counters", () => {
  for (const value of [null, undefined, "", "not-a-number", false, -1, Infinity]) {
    const session = normalizeSession({ id: "missing", risk_score: value, risk_available: true,
      packets_up: value, packets_down: value, bytes_up: value, bytes_down: value,
      counters_available: true, quality: { counters_original_observed_at: "2026-12-03T00:00:00Z" } });
    assert.ok(session);
    assert.equal(session.risk_available, false);
    assert.equal(session.counters_available, false);
    assert.deepEqual(Object.values(session.counter_availability!), [false, false, false, false]);
  }
});

test("per-field counter availability preserves valid zero aliases and survives detail normalization", () => {
  const session = normalizeSession({ id: "partial", packets_up: null, packets_original: 0,
    bytes_original: "12", packets_reply: null, bytes_reply: 0, risk_score: 0 });
  assert.ok(session);
  assert.equal(session.risk_available, true);
  assert.equal(session.risk_score, 0);
  assert.equal(session.counters_available, false);
  assert.deepEqual(session.counter_availability, { packets_up: true, packets_down: false, bytes_up: true, bytes_down: true });
  assert.equal(session.bytes_up, 12);
  assert.deepEqual(normalizeSessionDetail({ session })?.session.counter_availability, session.counter_availability);
  const unavailable = normalizeSession({ id: "disabled", packets_up: 0, packets_down: 0, bytes_up: 0, bytes_down: 0, counters_available: false });
  assert.ok(unavailable);
  assert.equal(unavailable.counters_available, false);
  assert.deepEqual(Object.values(unavailable.counter_availability!), [false, false, false, false]);
});

test("unavailable HTTP200 payload is an error distinct from a valid empty list or zero stats", () => {
  const unavailable = { status: "unavailable", error: "runtime disconnected", timestamp: "2026-12-03T00:00:00Z", items: [] };
  assert.throws(() => normalizeStats(unavailable), /runtime disconnected/);
  assert.throws(() => normalizeSessionPage(unavailable), /runtime disconnected/);
  assert.deepEqual(normalizeSessionPage({ items: [] }), []);
  assert.equal(normalizeStats({ active_sessions: 0, event_queue_dropped: 0 }).active_sessions, 0);
});

test("M3 enum confidence never becomes numeric evidence; real numeric confidence is separate", () => {
  const inspection = { mode: "IDS", state: "COMPLETE", coverage: "OBSERVED", application: { name: "TLS", source: "SURICATA_APP_PROTO", confidence: "HIGH" } };
  const qualitative = normalizeSession({ id: "enum", inspection });
  assert.ok(qualitative);
  assert.equal(qualitative.inspection?.application.confidence, "HIGH");
  assert.equal(qualitative.application_confidence_available, false);
  assert.notEqual(qualitative.application_confidence, 0.9);
  for (const value of [0, 0.42, 1]) {
    const numeric = normalizeSession({ id: "numeric", application_confidence: value, inspection });
    assert.ok(numeric);
    assert.equal(numeric.application_confidence_available, true);
    assert.equal(numeric.application_confidence, value);
    assert.equal(numeric.risk_available, false);
  }
  for (const value of [null, "HIGH", -0.1, 1.1]) {
    assert.equal(normalizeSession({ id: "invalid", application_confidence: value })?.application_confidence_available, false);
  }
});
