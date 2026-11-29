import { api, APIError } from "../api";
import type { NetworkServicesCapabilities } from "./types";

// An optional, authenticated, bounded read. A missing/old engine is read-only;
// it never becomes a positive capability based on network/schema failure.
export async function fetchNetworkServicesCapabilities(token: string, signal?: AbortSignal): Promise<NetworkServicesCapabilities> {
  const value = await api<NetworkServicesCapabilities>("/api/v1/network-services/capabilities", { signal }, token, 2000);
  const fail = () => { throw new APIError(0, "M5_CAPABILITY_UNSUPPORTED", "Engine chưa cung cấp capability M5 tương thích."); };
  if (!value || value.schema !== 1 || ![0, 190000].includes(value.config_mutation_timeout_ms) || typeof value.probed !== "boolean" || typeof value.production_ready !== "boolean" || typeof value.profile_digest !== "string" || value.profile_digest.length > 128) return fail();
  const list = (v: unknown, max: number, length: number): v is string[] | null => v === null || Array.isArray(v) && v.length <= max && v.every(x => typeof x === "string" && x.length > 0 && x.length <= length);
  if (!list(value.supported, 64, 96) || !list(value.available, 64, 96) || !list(value.unavailable_reasons, 32, 512)) return fail();
  const supported = new Set(value.supported ?? []), available = new Set(value.available ?? []);
  if (supported.size !== (value.supported?.length ?? 0) || available.size !== (value.available?.length ?? 0) || [...available].some(x => !supported.has(x))) return fail();
  const map = (v: unknown, max: number, valid: (item: unknown) => boolean) => v === null || typeof v === "object" && !Array.isArray(v) && Object.entries(v!).length <= max && Object.entries(v!).every(([key, item]) => key.length > 0 && key.length <= 128 && valid(item));
  if (!map(value.component_versions, 16, x => typeof x === "string" && x.length <= 256) || !map(value.limits, 64, x => typeof x === "number" && Number.isSafeInteger(x) && x >= 0)) return fail();
  if (!value.probed && (available.size || Object.keys(value.component_versions ?? {}).length || value.profile_digest || value.production_ready)) return fail();
  if (JSON.stringify(value).length > 16384) return fail();
  return value;
}
