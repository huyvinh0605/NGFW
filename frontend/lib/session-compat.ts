import { totalBytes, type EngineSession, type SessionGroup, type SessionPage } from './traffic';

// Compatibility for a rolling upgrade. Only used when the API ignores "view".
// Group across the existing bounded snapshot, never across separately fetched UI pages.
function keyOf(row: EngineSession) {
  const t = row.original_tuple;
  if (row.protocol !== 6 && row.protocol !== 17) return row.session_id;
  const identity = row.identity;
  const key = [t.src_ip,t.dst_ip,t.dst_port ?? 0,row.protocol,row.connection_type,
    row.source_zone,row.destination_zone,identity?.network_namespace,identity?.conntrack_zone ?? 0];
  return 'legacy_' + Buffer.from(JSON.stringify(key)).toString('base64url');
}

export function legacySessionPage(rows: EngineSession[], sampled: string, page: number,
                                  view: 'groups' | 'flows', member: string | null): SessionPage {
  const offset = (page - 1) * 50;
  const matching = member ? rows.filter(row => keyOf(row) === member) : rows;
  const result: SessionPage = { view, total: matching.length, page, page_size: 50,
    items: [], has_more: false, snapshot_time: sampled };
  if (view === 'flows') {
    result.items = matching.slice(offset, offset + 50);
    result.has_more = offset + 50 < matching.length;
    return result;
  }
  const entries = new Map<string, EngineSession[]>();
  for (const row of matching) {
    const key = keyOf(row);
    const list = entries.get(key);
    if (list) list.push(row);
    else entries.set(key,[row]);
  }
  result.group_total = entries.size;
  result.has_more = offset + 50 < entries.size;
  result.groups = {};
  const items: EngineSession[] = [];
  for (const [id, list] of Array.from(entries).slice(offset, offset + 50)) {
    const first = list[0];
    items.push(first);
    if (list.length < 2) continue;
    const g: SessionGroup = {id, count:list.length, source_ports:0, states:{}, bytes:0, packets:0,
      incomplete:false, first_seen:first.created_at, last_seen:first.last_seen || first.created_at};
    const ports = new Set<number>();
    for (const row of list) {
      ports.add(row.original_tuple.src_port ?? 0);
      g.states[row.state] = (g.states[row.state] ?? 0) + 1;
      const bytes = totalBytes(row);
      if (bytes === null || row.packets_original == null || row.packets_reply == null) g.incomplete = true;
      g.bytes += bytes ?? 0;
      g.packets += (row.packets_original ?? 0) + (row.packets_reply ?? 0);
      if (row.last_seen && Date.parse(row.last_seen) > Date.parse(g.last_seen)) g.last_seen = row.last_seen;
    }
    g.source_ports = ports.size;
    result.groups[first.session_id] = g;
  }
  result.items = items;
  return result;
}
