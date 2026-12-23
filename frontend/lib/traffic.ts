export const sessionStates = ['NEW', 'ESTABLISHED', 'CLOSING', 'CLOSED'] as const;
export const protocolNames: Readonly<Record<number, string>> = { 1: 'ICMP', 6: 'TCP', 17: 'UDP', 58: 'ICMPv6' };

export type Tuple = { src_ip: string; dst_ip: string; src_port?: number; dst_port?: number; protocol: number };
type Inspection = { application?: { name?: string; source?: string; confidence?: string; conflicted?: boolean }; mode?: string; state?: string; coverage?: string };
export type EngineSession = {
  identity?: {network_namespace?: string; conntrack_zone?: number};
  session_id: string; original_tuple: Tuple; translated_tuple?: Tuple; protocol: number; state: string;
  bytes_original?: number; bytes_reply?: number; packets_original?: number; packets_reply?: number;
  created_at: string; last_seen?: string; expires_at?: string; closed_at?: string;
  connection_type?: string; source_zone?: string; destination_zone?: string;
  effective_decision?: string; matched_policy_id?: string; inspection?: Inspection;
  application_protocol?: Inspection['application'];
  quality?: { missing_fields?: string[]; counters_original_observed_at?: string; counters_reply_observed_at?: string };
};
export type SessionGroup = {
  id: string; count: number; source_ports: number; states: Record<string, number>;
  bytes: number; packets: number; incomplete: boolean; first_seen: string; last_seen: string;
};
export type SessionPage = { view?: 'flows' | 'groups'; groups?: Record<string, SessionGroup>; group_total?: number; items: EngineSession[] | null; total: number; page: number; page_size: number; has_more: boolean; snapshot_time: string };
export type SessionDetail = { session: EngineSession; request?: { scheme: string; observed_at: string; verdict?: string } };

export function protocolName(protocol?: number) {
  return protocol ? protocolNames[protocol] ?? `IP ${protocol}` : '—';
}

export function application(session: EngineSession) {
  const app = session.application_protocol ?? session.inspection?.application;
  if (!app?.name || app.name.toUpperCase() === 'UNKNOWN') return undefined;
  return app;
}

export function applicationLabel(session: EngineSession) {
  return application(session)?.name ?? 'N/A';
}

export function applicationHint(session: EngineSession) {
  const app = application(session);
  if (app) return [app.source, app.confidence, app.conflicted ? 'Bằng chứng mâu thuẫn' : ''].filter(Boolean).join(' · ');
  return session.inspection?.mode === 'OFF'
    ? 'Chưa có bằng chứng nhận diện ứng dụng. M3 không được chọn cho phiên này; chưa có nhận diện M4 liên kết. Cổng đích không phải bằng chứng giao thức.'
    : 'Backend chưa nhận diện được giao thức ứng dụng của phiên này.';
}

export function totalBytes(session: EngineSession) {
  const missing = session.quality?.missing_fields ?? [];
  if (missing.some(field => ['counters', 'counters_original', 'counters_reply'].includes(field))) return null;
  const { bytes_original, bytes_reply } = session;
  return typeof bytes_original === 'number' && typeof bytes_reply === 'number' && Number.isSafeInteger(bytes_original + bytes_reply)
    ? bytes_original + bytes_reply : null;
}

export function formatBytes(value: number | null) {
  if (value === null) return '—';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
  const index = Math.min(units.length - 1, value > 0 ? Math.floor(Math.log(value) / Math.log(1024)) : 0);
  return `${Number((value / 1024 ** index).toFixed(2))} ${units[index]}`;
}

export function duration(session: EngineSession, snapshot?: string) {
  const elapsed = Math.floor((Date.parse(session.closed_at || snapshot || '') - Date.parse(session.created_at)) / 1000);
  if (!Number.isFinite(elapsed) || elapsed < 0) return '—';
  const parts = [Math.floor(elapsed / 3600), Math.floor(elapsed / 60) % 60, elapsed % 60];
  return parts.map((part, i) => part || i === 2 ? `${part}${['h', 'm', 's'][i]}` : '').filter(Boolean).join(' ');
}

export function endpoint(ip: string, port?: number) {
  if (!port) return ip;
  return `${ip.includes(':') ? `[${ip}]` : ip}:${port}`;
}
