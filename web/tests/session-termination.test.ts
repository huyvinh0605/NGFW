import assert from "node:assert/strict";
import test from "node:test";
import { terminateRuntimeSession } from "../src/api.ts";

test("termination rejects the old revoke-only response and requires the matching kernel deletion receipt", async () => {
  const original = globalThis.fetch;
  const originalWindow = (globalThis as Record<string, unknown>).window;
  (globalThis as Record<string, unknown>).window = { setTimeout, clearTimeout };
  try {
    for (const receipt of [
      { session_id: "selected", revoked: true, enforcement: "DROP" },
      { session_id: "other", terminated: true, conntrack_deleted: true },
      { session_id: "selected", terminated: true, conntrack_deleted: false },
    ]) {
      globalThis.fetch = async () => new Response(JSON.stringify({ success: true, data: receipt }), { status: 200 });
      await assert.rejects(terminateRuntimeSession("selected", "operator-token"), /conntrack/);
    }
    let url = "", method = "";
    globalThis.fetch = async (input, init) => {
      url = String(input); method = String(init?.method);
      return new Response(JSON.stringify({ success: true, data: { session_id: "selected", terminated: true, conntrack_deleted: true, tcp_reset_sent: false } }), { status: 200 });
    };
    await terminateRuntimeSession("selected", "operator-token");
    assert.equal(url, "/api/v1/sessions/selected");
    assert.equal(method, "DELETE");
    globalThis.fetch = async () => new Response(JSON.stringify({ success: false, error: { code: "ENGINE_UNAVAILABLE", message: "kernel refused deletion" } }), { status: 503 });
    await assert.rejects(terminateRuntimeSession("selected", "operator-token"), /kernel refused deletion/);
  } finally {
    globalThis.fetch = original;
    if (originalWindow === undefined) delete (globalThis as Record<string, unknown>).window;
    else (globalThis as Record<string, unknown>).window = originalWindow;
  }
});
