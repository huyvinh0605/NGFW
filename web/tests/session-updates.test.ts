import assert from "node:assert/strict";
import test from "node:test";
import { retainSessionUpdates, sessionUpdatePage, updateValue } from "../src/sessionUpdates.ts";

test("sparse updates keep exact counters, exclude unknown fields, expire on server age and never extend duplicate TTL", () => {
  const serverAt = Date.parse("2026-11-13T10:00:05Z"), receivedAt = serverAt + 3600000;
  const input = { session_id: "sess-A", session: { session_id: "sess-A" }, stream_id: "S", snapshot_time: new Date(serverAt).toISOString(), retention_seconds: 10, next_sequence: "9007199254740993", items: [
    { sequence: "9007199254740993", observed_at: "2026-11-13T10:00:00Z", changes: { bytes_original: "18446744073709551615", headers: "secret", policy_id: "" } },
  ] };
  const page = sessionUpdatePage(input, "sess-A", receivedAt, 100);
  assert.equal(page.items[0].expiresAt, receivedAt + 4900);
  assert.equal(page.items[0].changes.bytes_original, "18446744073709551615");
  assert.equal(page.items[0].changes.headers, undefined);
  assert.equal(updateValue("bytes_original", "18446744073709551615"), "18.446.744.073.709.551.615");
  assert.equal(retainSessionUpdates(page.items, [], receivedAt + 4900).length, 0);
  const duplicate = { ...page.items[0], expiresAt: receivedAt + 10000 };
  assert.equal(retainSessionUpdates(page.items, [duplicate], receivedAt)[0].expiresAt, receivedAt + 4900);
  assert.throws(() => sessionUpdatePage(input, "sess-B", receivedAt), /không hợp lệ/);
  assert.equal(sessionUpdatePage({ ...input, snapshot_time: "2026-11-13T10:00:10Z" }, "sess-A", receivedAt).items.length, 0);
});
