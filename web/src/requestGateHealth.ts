import { record, text } from "./eventData";

export function requestGateHealthLabel(value: unknown, now = Date.now()): string {
  const health = record(value);
  if (!value) return "M4 đang chờ trạng thái";
  if (health.unavailable) return "M4 không đọc được trạng thái";
  if (health.enabled === false) return "M4 đã tắt";
  const updated = Date.parse(text(health.updated_at));
  if (!Number.isFinite(updated) || now - updated > 10000 || updated > now + 5000) return "M4 dữ liệu health đã cũ";
  const ready = Number(health.workers_ready), total = Number(health.workers_total);
  if (!Number.isInteger(ready) || !Number.isInteger(total) || ready < 0 || total < 1 || ready > total || total > 4) return "M4 trạng thái worker không hợp lệ";
  if (!health.proxy_reachable) return "M4 chưa có heartbeat từ proxy";
  if (ready === 0) return `M4 không thể kiểm tra · 0/${total} worker`;
  if (health.status !== "healthy" || ready < total) return `M4 suy giảm · ${ready}/${total} worker`;
  return `M4 đang hoạt động · ${ready}/${total} worker`;
}
