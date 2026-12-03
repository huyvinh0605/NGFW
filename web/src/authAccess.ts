import { api, APIError } from "./api";
import type { User } from "./types";

export type AccessAction = "operator" | "admin";
export type AccessState = {
  status: "anonymous" | "checking" | "account" | "api-token" | "rejected" | "unavailable";
  user?: User;
  accounts?: "available" | "absent" | "unknown";
  message?: string;
};

export function validUser(value: unknown): value is User {
  if (!value || typeof value !== "object") return false;
  const u = value as User;
  return typeof u.id === "string" && !!u.id && typeof u.username === "string" && !!u.username &&
    ["VIEWER", "OPERATOR", "ADMIN"].includes(u.role) && typeof u.enabled === "boolean";
}

export function canAccess(state: AccessState, action: AccessAction): boolean {
  if (state.status === "api-token") return true;
  if (state.status !== "account" || !state.user?.enabled) return false;
  return state.user.role === "ADMIN" || (action === "operator" && state.user.role === "OPERATOR");
}

export function accessLabel(state: AccessState): string {
  if (state.status === "checking") return "Đang xác minh quyền";
  if (state.status === "account") return state.user?.role ?? "Chưa xác minh vai trò";
  if (state.status === "api-token") return "API token đã xác minh · quyền quản trị";
  if (state.status === "rejected") return "Token không hợp lệ hoặc đã hết hạn";
  if (state.status === "unavailable") return "Chưa xác minh được quyền";
  return "Chỉ đọc · cần xác thực";
}

export function accountsAbsent(error: unknown): boolean {
  return error instanceof APIError && error.status === 404 && error.code === "NOT_FOUND" &&
    error.message === "account authentication is not configured";
}

// /auth/me authenticates account sessions only. A static token must instead
// prove access to /users, whose middleware requires ADMIN before its handler.
// Never infer authority from public health/config or a VIEWER runtime read.
export async function resolveAccess(token: string, signal?: AbortSignal): Promise<AccessState> {
  let accounts: AccessState["accounts"] = "unknown";
  try {
    const user = await api<unknown>("/api/v1/auth/me", { signal }, token);
    if (!validUser(user) || !user.enabled) return { status: "unavailable", message: "Phản hồi danh tính không hợp lệ" };
    return { status: "account", user, accounts: "available" };
  } catch (error) {
    if (!(error instanceof APIError)) return { status: "unavailable" };
    if (error.status === 401) accounts = "available";
    else if (error.status === 404 && error.code === "NOT_FOUND" && error.message === "authentication is not configured") accounts = "absent";
    else return { status: "unavailable", message: "Không thể xác minh danh tính; hãy thử lại" };
  }
  if (!token) return { status: "anonymous", accounts };
  try {
    const users = await api<unknown>("/api/v1/users", { signal }, token);
    if (!Array.isArray(users) || !users.every(validUser)) return { status: "unavailable", accounts, message: "Phản hồi xác minh quyền không hợp lệ" };
    return { status: "api-token", accounts: "available" };
  } catch (error) {
    if (accounts === "absent" && accountsAbsent(error)) return { status: "api-token", accounts: "absent" };
    if (error instanceof APIError && error.status === 401) return { status: "rejected", accounts };
    return { status: "unavailable", accounts, message: error instanceof APIError && error.status === 403 ? "Chưa xác minh được vai trò có quyền quản trị" : "Không thể xác minh quyền; hãy thử lại" };
  }
}
