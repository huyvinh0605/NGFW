export type NIC = { name: string; index: number; rx_bytes: number; tx_bytes: number; rx_mbps: number | null; tx_mbps: number | null };
export type Resource = { percent: number; used_bytes: number; total_bytes: number };
export type DashboardSnapshot = {
  sampled_at: string;
  counters: null | { active_connections: number; allowed_connections: number; m3_blocked_events: number; waf_blocked_requests: number; sampled_at: string; scope: string };
  resources: null | { sampled_at: string; cpu_percent: number | null; memory: Resource | null; disk: Resource | null; uptime_seconds: number | null; interfaces: NIC[]; errors: Record<string, string> };
  runtime_health?: { status: string; message?: string };
  errors: Record<string, string>;
};
export type TrafficPoint = { time: number; incoming: number | null; outgoing: number | null };
export function percent(value: number | null | undefined): number | null {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 && value <= 100 ? Math.round(value * 10) / 10 : null;
}
export function freshResources(data: DashboardSnapshot | null) {
  const value = data?.resources;
  // Compare appliance timestamps, not the browser clock (lab VMs may use a different date).
  const age = value && data ? Date.parse(data.sampled_at) - Date.parse(value.sampled_at) : NaN;
  return value && Number.isFinite(age) && age >= -1000 && age <= 10000 ? value : null;
}
