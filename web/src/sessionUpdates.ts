import { record, sequence, text } from "./eventData";
import { normalizeSessionDetail } from "./runtimeData";

export const updateFieldNames: Record<string, string> = {
  state: "Trạng thái", connection_type: "Loại kết nối", decision: "Decision", policy_id: "Policy",
  application: "Ứng dụng", inspection_state: "Trạng thái inspection", inspection_mode: "Chế độ inspection",
  cache_state: "Policy cache", revoked: "Đã revoke",
  counters_available: "Counters khả dụng", bytes_original: "Byte original", bytes_reply: "Byte reply",
  packets_original: "Packet original", packets_reply: "Packet reply",
};
export type SessionDelta = { sequence: string; at: string; expiresAt: number; changes: Record<string, string> };

export function sessionUpdatePage(value: unknown, sessionID: string, receivedAt: number, elapsed = 0) {
  const page = record(value), detail = normalizeSessionDetail(page), ttl = Number(page.retention_seconds);
  const serverTime = Date.parse(text(page.snapshot_time));
  if (text(page.session_id) !== sessionID || detail?.session.id !== sessionID || !text(page.stream_id) || !Number.isFinite(serverTime) || !Number.isInteger(ttl) || ttl < 1 || ttl > 10 || !Array.isArray(page.items) || page.items.length > 16) throw new Error("Dữ liệu cập nhật session không hợp lệ");
  const items: SessionDelta[] = page.items.flatMap(raw => {
    const item = record(raw), at = text(item.observed_at), time = Date.parse(at), changes: Record<string, string> = {};
    if (!Number.isFinite(time)) throw new Error("Thời gian cập nhật session không hợp lệ");
    for (const [key, val] of Object.entries(record(item.changes))) {
      if (!Object.prototype.hasOwnProperty.call(updateFieldNames, key)) continue;
      if (typeof val !== "string" || val.length > 128 || /^(bytes|packets)_/.test(key) && !/^\d{1,20}$/.test(val)) throw new Error("Trường cập nhật session không hợp lệ");
      changes[key] = val;
    }
    const remaining = Math.min(ttl * 1000, time + ttl * 1000 - serverTime) - Math.max(0, elapsed);
    if (remaining <= 0 || !Object.keys(changes).length) return [];
    return [{ sequence: sequence(item.sequence), at, expiresAt: receivedAt + remaining, changes }];
  });
  return { session: detail.session, stream: text(page.stream_id), next: sequence(page.next_sequence), items, gap: page.gap === true };
}

export function retainSessionUpdates(previous: SessionDelta[], incoming: SessionDelta[], now: number): SessionDelta[] {
  const rows = new Map<string, SessionDelta>();
  for (const item of [...previous, ...incoming]) {
    if (item.expiresAt <= now) continue;
    const prior = rows.get(item.sequence);
    rows.set(item.sequence, prior ? { ...item, expiresAt: Math.min(prior.expiresAt, item.expiresAt) } : item);
  }
  return [...rows.values()].sort((a, b) => BigInt(a.sequence) < BigInt(b.sequence) ? -1 : BigInt(a.sequence) > BigInt(b.sequence) ? 1 : 0).slice(-16);
}

export function updateValue(key: string, value: string): string {
  if (/^(bytes|packets)_/.test(key) && /^\d+$/.test(value)) return BigInt(value).toLocaleString("vi-VN");
  if (key === "counters_available") return value === "true" ? "Có" : "Chưa có";
  return value || "—";
}
