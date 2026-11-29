import assert from "node:assert/strict";
import test from "node:test";
import { api, APIError } from "../src/api";

test("negotiates only config budgets, caches briefly and never retries a lost mutation", async () => {
  const before = { window: globalThis.window, fetch: globalThis.fetch };
  const delays: number[] = [];
  const requests: string[] = [];
  let capsReads = 0;
  let failWrite = false;
  let schema = 1;
  let capStatus = 200;
  let capability = 190_000;
  Object.defineProperty(globalThis, "window", { configurable: true, value: {
    setTimeout(_callback: () => void, delay: number) { delays.push(delay); return delays.length; },
    clearTimeout() {},
    localStorage: { getItem: () => "" },
  } });
  globalThis.fetch = async (input, init) => {
    const path = String(input);
    requests.push(path);
    if (path.includes("capabilities")) {
      capsReads++;
      return new Response(JSON.stringify(capStatus === 200 ? { success: true, data: { schema, config_mutation_timeout_ms: capability } } : { success: false, error: { code: capStatus === 401 ? "UNAUTHORIZED" : "M5_CAPABILITY_UNSUPPORTED" } }), { status: capStatus });
    }
    if (failWrite) throw new TypeError("response lost");
    assert.ok(init?.signal);
    return new Response(JSON.stringify({ success: true, data: { version: 1 } }));
  };
  try {
    await api("/api/v1/policies/commit", { method: "POST", body: "{}" }, "paired");
    assert.deepEqual(delays, [2_000, 205_000]);
    await api("/api/v1/policies/rollback", { method: "POST" }, "paired");
    assert.equal(capsReads, 1);
    assert.equal(delays.at(-1), 205_000);
    await api("/api/v1/policies/validate", { method: "POST" }, "paired");
    assert.equal(delays.at(-1), 95_000);
    await api("/api/v1/sessions", {}, "paired");
    assert.equal(delays.at(-1), 8_000);
    capability = 0;
    await api("/api/v1/policies/commit", { method: "POST" }, "read-only");
    assert.equal(delays.at(-1), 95_000);
    schema = 2; capability = 190_000;
    await api("/api/v1/policies/commit", { method: "POST" }, "wrong-schema");
    assert.equal(delays.at(-1), 95_000);
    capStatus = 404;
    await api("/api/v1/policies/rollback", { method: "POST" }, "old-api");
    assert.equal(delays.at(-1), 95_000);
    capStatus = 401;
    const writesBefore = requests.filter(path => path.endsWith("/commit")).length;
    await assert.rejects(api("/api/v1/policies/commit", { method: "POST" }, "invalid-token"), (error: unknown) => error instanceof APIError && error.status === 401);
    assert.equal(requests.filter(path => path.endsWith("/commit")).length, writesBefore);
    capStatus = 200; schema = 1; failWrite = true;
    await assert.rejects(api("/api/v1/policies/commit", { method: "POST" }, "lost-reply"), (error: unknown) => error instanceof APIError && error.code === "NETWORK_ERROR");
    assert.equal(requests.filter(path => path.endsWith("/commit")).length, writesBefore + 1);
    const cancelled = new AbortController(); cancelled.abort();
    const count = requests.length;
    await assert.rejects(api("/api/v1/policies/rollback", { method: "POST", signal: cancelled.signal }, "cancelled"), (error: unknown) => error instanceof APIError && error.code === "ABORTED");
    assert.equal(requests.length, count);
  } finally {
    Object.defineProperty(globalThis, "window", { configurable: true, value: before.window });
    globalThis.fetch = before.fetch;
  }
});
