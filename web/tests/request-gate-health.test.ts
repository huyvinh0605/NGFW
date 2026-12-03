import assert from "node:assert/strict";
import test from "node:test";
import { requestGateHealthLabel } from "../src/requestGateHealth";

test("M4 distinguishes busy healthy workers, partial recovery, total failure and stale health", () => {
  const now = Date.parse("2026-11-30T12:00:00Z");
  const health = { enabled: true, status: "healthy", proxy_reachable: true, workers_ready: 2, workers_total: 2, workers_busy: 2, workers_idle: 0, updated_at: new Date(now).toISOString() };
  assert.match(requestGateHealthLabel(health, now), /đang hoạt động.*2\/2/);
  assert.match(requestGateHealthLabel({ ...health, status: "degraded", workers_ready: 1 }, now), /suy giảm.*1\/2/);
  assert.match(requestGateHealthLabel({ ...health, status: "degraded", workers_ready: 0 }, now), /không thể kiểm tra.*0\/2/);
  assert.match(requestGateHealthLabel(health, now + 11000), /đã cũ/);
  assert.match(requestGateHealthLabel({ ...health, workers_ready: 6 }, now), /không hợp lệ/);
});
