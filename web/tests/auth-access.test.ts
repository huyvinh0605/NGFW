import assert from "node:assert/strict";
import test from "node:test";
import { resolveAccess, canAccess } from "../src/authAccess.ts";

const user = (role: string) => ({ id: "account-1", username: "account-one", role, enabled: true });
const ok = (data: unknown) => new Response(JSON.stringify({ success: true, data }), { status: 200 });
const error = (status: number, message = "authentication required", code = "UNAUTHORIZED") =>
  new Response(JSON.stringify({ success: false, error: { code, message } }), { status });

async function fixture(me: () => Response, users: () => Response, check: (calls: string[]) => Promise<void>) {
  const old = { fetch: globalThis.fetch, window: globalThis.window };
  const calls: string[] = [];
  Object.defineProperty(globalThis, "window", { configurable: true, value: { setTimeout, clearTimeout } });
  globalThis.fetch = async (input) => { const path = String(input); calls.push(path); return path.endsWith("/me") ? me() : users(); };
  try { await check(calls); } finally {
    globalThis.fetch = old.fetch;
    Object.defineProperty(globalThis, "window", { configurable: true, value: old.window });
  }
}

for (const role of ["VIEWER", "OPERATOR", "ADMIN"]) {
  test(`verified ${role} permission mapping survives identity resolution`, async () => {
    await fixture(() => ok(user(role)), () => { throw new Error("must not probe users for a verified account"); }, async calls => {
      const state = await resolveAccess("fixture-account");
      assert.equal(state.status, "account"); assert.equal(state.user?.role, role);
      assert.equal(canAccess(state, "operator"), role !== "VIEWER");
      assert.equal(canAccess(state, "admin"), role === "ADMIN");
      assert.deepEqual(calls, ["/api/v1/auth/me"]);
    });
  });
}
test("static credential uses guarded users success after expected me401, without inventing an account", async () => {
  await fixture(() => error(401), () => ok([user("ADMIN")]), async () => {
    const state = await resolveAccess("fixture-static");
    assert.equal(state.status, "api-token"); assert.equal(state.user, undefined); assert.equal(canAccess(state, "admin"), true);
  });
});
test("invalid credential cannot acquire permission through public/capability results", async () => {
  await fixture(() => error(401), () => error(401), async () => {
    const state = await resolveAccess("fixture-invalid");
    assert.equal(state.status, "rejected"); assert.equal(canAccess(state, "operator"), false);
  });
});
test("static-only handler404 is recognized narrowly; generic404 never grants authority", async () => {
  for (const message of ["account authentication is not configured", "not found"]) {
    await fixture(() => error(404, "authentication is not configured", "NOT_FOUND"), () => error(404, message, "NOT_FOUND"), async () => {
      const state = await resolveAccess("fixture-static");
      assert.equal(canAccess(state, "admin"), message === "account authentication is not configured");
    });
  }
});
test("403, network failure and malformed identity remain locked", async () => {
  for (const response of [() => error(403, "admin role required", "FORBIDDEN"), () => { throw new Error("network failure"); }, () => ok({ arbitrary: true })]) {
    await fixture(() => error(401), response, async () => {
      const state = await resolveAccess("fixture-unverified");
      assert.equal(state.status, "unavailable"); assert.equal(canAccess(state, "admin"), false);
      assert.notEqual(state.accounts, "absent");
    });
  }
  await fixture(() => ok(user("UNKNOWN_ROLE")), () => ok([]), async calls => {
    const state = await resolveAccess("fixture-account");
    assert.equal(state.status, "unavailable"); assert.equal(calls.length, 1);
  });
});
