"use client";

import { useEffect, useState } from 'react';
import { Activity, Download, Eye, RefreshCw } from 'lucide-react';
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { useDashboard, useLiveQuery } from "@/lib/live-query";
import { freshResources, TrafficPoint } from '@/lib/dashboard';
import { application, applicationLabel, applicationHint, duration, endpoint, EngineSession, formatBytes, protocolName, protocolNames, SessionDetail, SessionGroup, SessionPage, sessionStates, totalBytes } from '@/lib/traffic';

const badgeColors: Record<string, string> = {
  NEW: 'bg-fw-info/10 text-fw-info border-fw-info/30',
  ESTABLISHED: 'bg-fw-success/10 text-fw-success border-fw-success/30',
  CLOSING: 'bg-fw-warning/10 text-fw-warning border-fw-warning/30',
};
const chartTooltip = { background: 'rgb(var(--fw-panel))', border: '1px solid rgb(var(--fw-line))' };

async function read<T>(url: string, signal: AbortSignal): Promise<T> {
  const response = await fetch(url, { cache: 'no-store', signal: AbortSignal.any([signal, AbortSignal.timeout(9500)]) });
  const body = await response.json();
  if (!response.ok || !body.success || !body.data) throw new Error(body.error || `API trả HTTP ${response.status}`);
  return body.data;
}

function csvField(value: string | number) {
  const text = String(value);
  const safe = /^[\t\r\n]|^\s*[=+\-@]/.test(text) ? `'${text}` : text;
  return `"${safe.replace(/"/g, '""')}"`;
}

function groupBytes(group: SessionGroup) {
  return !group.incomplete && Number.isSafeInteger(group.bytes) ? group.bytes : null;
}

function downloadSessions(rows: EngineSession[], snapshot: SessionPage | null | undefined) {
  const sampledAt = snapshot?.snapshot_time;
  const grouped = snapshot?.view === 'groups';
  const columns = ['Session ID', 'Source IP', 'Source Port', 'Destination IP', 'Protocol', 'Port', 'State', 'Bytes', 'Duration', 'Application'];
  if (grouped) columns.push('Sessions', 'Unique source ports');
  const records = rows.map(row => {
    const g = snapshot?.groups?.[row.session_id];
    const values = [g ? '' : row.session_id, row.original_tuple.src_ip, g ? '' : row.original_tuple.src_port ?? '', row.original_tuple.dst_ip, protocolName(row.protocol),
      row.original_tuple.dst_port ?? '', g ? Object.entries(g.states).map(([s,n]) => s+' '+n).join(', ') : row.state,
      (g ? groupBytes(g) : totalBytes(row)) ?? '', duration(row, sampledAt), g ? '' : applicationLabel(row)];
    if (grouped) values.push(g?.count ?? 1, g?.source_ports ?? (row.protocol === 6 || row.protocol === 17 ? 1 : ''));
    return values;
  });
  const csv = [columns, ...records].map(fields => fields.map(csvField).join(',')).join('\r\n');
  const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = 'enel-live-sessions.csv';
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function SessionDialog({ row, onClose }: { row: EngineSession; onClose: () => void }) {
  const [detail, setDetail] = useState<SessionDetail | null>(null);
  const [error, setError] = useState('');
  useEffect(() => {
    const controller = new AbortController();
    read<SessionDetail>(`/api/sentinel/sessions/${encodeURIComponent(row.session_id)}`, controller.signal)
      .then(setDetail).catch((cause: Error) => { if (!controller.signal.aborted) setError(cause.message); });
    return () => controller.abort();
  }, [row.session_id]);

  const session = detail?.session ?? row;
  const { original_tuple: original, translated_tuple: translated } = session;
  const app = application(session);
  const fields = [
    ['Nguồn', endpoint(original.src_ip, original.src_port)],
    ['Đích', endpoint(original.dst_ip, original.dst_port)],
    ['Protocol', protocolName(session.protocol)],
    ['State', session.state],
    ['Hướng', session.connection_type],
    ['Zone', session.source_zone && session.destination_zone ? `${session.source_zone} → ${session.destination_zone}` : undefined],
    ['Application', app ? [app.name, app.source, app.confidence].filter(Boolean).join(' · ') : applicationHint(session)],
    ['Bắt đầu theo dõi', session.created_at],
    ['Lưu lượng', formatBytes(totalBytes(session))],
    ['Policy', session.matched_policy_id],
    ['Quyết định', session.effective_decision],
    ['NAT', translated ? `${endpoint(translated.src_ip, translated.src_port)} → ${endpoint(translated.dst_ip, translated.dst_port)}` : undefined],
    ['Request M4 gần nhất', detail?.request ? [detail.request.scheme.toUpperCase(), detail.request.verdict].filter(Boolean).join(' · ') : undefined],
  ];
  return <Dialog open onOpenChange={open => { if (!open) onClose(); }}><DialogContent>
    <DialogHeader><DialogTitle>Chi tiết phiên</DialogTitle><DialogDescription className="break-all font-mono">{row.session_id}</DialogDescription></DialogHeader>
    {error ? <p role="alert" className="text-fw-warning">{error} Đang hiển thị bản ghi đã tải từ bảng.</p> : !detail && <p role="status">Đang tải chi tiết…</p>}
    <dl className="grid grid-cols-[minmax(80px,1fr)_2fr] gap-x-4 gap-y-2">
      {fields.map(([label, value]) => value && <div key={label} className="contents"><dt className="text-fw-muted">{label}</dt><dd className="break-words">{value}</dd></div>)}
    </dl>
  </DialogContent></Dialog>;
}

function GroupDialog({row, group, filters, onClose}: {
  row: EngineSession; group: SessionGroup; filters: string; onClose: () => void;
}) {
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState<EngineSession | null>(null);
  const params = new URLSearchParams(filters);
  params.set('view', 'flows');
  params.set('group_id', group.id);
  params.set('page', String(page));
  const {data, error} = useLiveQuery<SessionPage>('/api/sentinel/sessions?' + params, false, 0);
  const tuple = row.original_tuple;
  return <Dialog open onOpenChange={open => { if (!open) onClose(); }}><DialogContent className="sm:max-w-3xl max-h-[85vh] overflow-y-auto">
    <DialogHeader><DialogTitle>Chi tiết nhóm phiên · {protocolName(row.protocol)}</DialogTitle>
      <DialogDescription className="font-mono break-all">{tuple.src_ip} → {endpoint(tuple.dst_ip,tuple.dst_port)}</DialogDescription>
    </DialogHeader>
    <div className="flex flex-wrap gap-x-4 gap-y-1">
      <span>{group.count} phiên · {group.source_ports} cổng nguồn</span>
      <span>{formatBytes(groupBytes(group))} · {group.incomplete ? '—' : group.packets} gói</span>
      <span>{Object.entries(group.states).map(([s,n]) => s+' '+n).join(' · ')}</span>
    </div>
    <div className="text-fw-muted">Đầu tiên {new Date(group.first_seen).toLocaleString()} · Gần nhất {new Date(group.last_seen).toLocaleString()}</div>
    {error ? <p role="alert">{error}</p> : !data ? <p role="status">Đang tải phiên…</p> : <>
      <div className="overflow-auto max-h-[45vh]">
        <table className="text-left"><thead><tr>{['Source Port','State','Bytes','Duration','Application','Actions'].map(h => <th key={h}>{h}</th>)}</tr></thead>
          <tbody>{data.items?.map(item => <tr key={item.session_id}>
            <td className="font-mono">{item.original_tuple.src_port ?? 0}</td>
            <td><Badge variant="outline" className={badgeColors[item.state]}>{item.state}</Badge></td>
            <td>{formatBytes(totalBytes(item))}</td><td>{duration(item, data.snapshot_time)}</td>
            <td title={applicationHint(item)}>{applicationLabel(item)}</td>
            <td><Button variant="ghost" size="icon" aria-label={`Xem chi tiết ${item.session_id}`} onClick={() => setSelected(item)}><Eye /></Button></td>
          </tr>)}</tbody>
        </table>
        {!data.items?.length && <p className="p-3">Không còn phiên trên trang này.</p>}
      </div>
      <div className="flex gap-2 items-center flex-wrap">
        <span className="mr-auto">Trang {page} · {data.total} phiên lúc {new Date(data.snapshot_time).toLocaleTimeString()}</span>
        <Button variant="outline" disabled={!data.items?.length} onClick={() => downloadSessions(data.items ?? [], data)}>Export CSV</Button>
        <Button variant="outline" disabled={page <= 1} onClick={() => setPage(p => p - 1)}>Trang trước</Button>
        <Button variant="outline" disabled={!data.has_more} onClick={() => setPage(p => p + 1)}>Trang sau</Button>
      </div>
    </>}
    {selected && <SessionDialog row={selected} onClose={() => setSelected(null)} />}
  </DialogContent></Dialog>;
}

export default function TrafficMonitor() {
  const [page, setPage] = useState(1);
  const [state, setState] = useState('');
  const [protocol, setProtocol] = useState('');
  const [direction, setDirection] = useState('FORWARD');
  const [search, setSearch] = useState('');
  const [auto, setAuto] = useState(true);
  const [refresh, setRefresh] = useState(0);
  const {data:dashboard, error:trafficError} = useDashboard(auto, refresh);
  const [interfaceName, setInterfaceName] = useState('');
  const [history, setHistory] = useState<{ id: string; points: TrafficPoint[] }>({ id: '', points: [] });
  const [selected, setSelected] = useState<EngineSession | null>(null);

  const [grouped, setGrouped] = useState(true);
  const [detail, setDetail] = useState<{ row: EngineSession; group: SessionGroup; filters: string } | null>(null);
  const filters = new URLSearchParams({ page: String(page), view: grouped ? 'groups' : 'flows' });
  if (state) filters.set('state', state);
  if (protocol) filters.set('protocol', protocol);
  if (direction) filters.set('connection_type', direction);
  const query = filters.toString();

  const {data:snapshot, error:sessionError, loading:busy} =
    useLiveQuery<SessionPage>('/api/sentinel/sessions?' + query, auto, refresh);
  useEffect(() => {
    if (snapshot && snapshot.page > 1 && !snapshot.items?.length)
      setPage(Math.max(1, Math.ceil((snapshot.group_total ?? snapshot.total) / snapshot.page_size)));
  }, [snapshot]);

  const resources = freshResources(dashboard);
  const nics = resources?.interfaces;
  const nic = nics?.find(item => item.name === interfaceName) ?? nics?.find(item => item.name !== 'lo') ?? nics?.[0];
  const sampleTime = resources?.sampled_at;
  useEffect(() => {
    if (!nic || !sampleTime) {
      setHistory({ id: '', points: [] });
      return;
    }
    const id = `${nic.name}/${nic.index}`;
    const time = Date.parse(sampleTime);
    setHistory(previous => {
      const points = previous.id === id ? previous.points : [];
      if (points[points.length - 1]?.time === time) return previous;
      return { id, points: [...points.slice(-119), { time, incoming: nic.rx_mbps, outgoing: nic.tx_mbps }] };
    });
  }, [nic, sampleTime]);

  const rows = snapshot?.items ?? [];
  const term = search.trim().toLowerCase();
  const groupFor = (row: EngineSession) => snapshot?.groups?.[row.session_id];
  const visible = rows.filter(row => !term || [groupFor(row) ? row.original_tuple.src_ip : endpoint(row.original_tuple.src_ip, row.original_tuple.src_port), row.original_tuple.dst_ip, groupFor(row) ? '' : applicationLabel(row)]
    .some(value => value.toLowerCase().includes(term)));
  const byProtocol = new Map<string, number>();
  for (const row of visible) {
    const name = protocolName(row.protocol);
    byProtocol.set(name, (byProtocol.get(name) ?? 0) + (groupFor(row)?.count ?? 1));
  }
  const knownBytes = visible.map(row => { const g = groupFor(row); return g ? groupBytes(g) : totalBytes(row); }).filter(value => value !== null);
  const pageBytes = snapshot && knownBytes.length === visible.length
    ? formatBytes(knownBytes.reduce((sum, value) => sum + value, 0)) : '—';
  const readPoints = history.id === `${nic?.name}/${nic?.index}` ? history.points : [];

  return <div className="space-y-4">
    <div className="flex items-center justify-between gap-3 flex-wrap">
      <h1>Traffic Monitor</h1>
      <div className="flex gap-2">
        <Button variant="outline" onClick={() => setRefresh(value => value + 1)} disabled={busy}><RefreshCw aria-hidden="true" />Refresh</Button>
        <Button variant="outline" onClick={() => downloadSessions(visible, snapshot)} disabled={!visible.length}><Download aria-hidden="true" />Export CSV</Button>
      </div>
    </div>

    <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
      {[
        ['Active Sessions', (!state && !protocol && !direction ? snapshot?.total : dashboard?.counters?.active_connections) ?? '—'],
        ['Traffic · Visible Sessions', pageBytes],
        ['Unique IPs · Visible Sessions', snapshot ? new Set(visible.flatMap(row => [row.original_tuple.src_ip, row.original_tuple.dst_ip])).size : '—'],
        ['Applications · Visible Sessions', snapshot && !visible.some(groupFor) ? new Set(visible.flatMap(row => application(row)?.name || [])).size : '—'],
      ].map(([label, value]) => <Card key={label}><CardHeader><CardTitle>{label}</CardTitle></CardHeader><CardContent className="text-2xl font-semibold">{value}</CardContent></Card>)}
    </div>

    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      <Card><CardHeader><div className="flex flex-wrap items-center justify-between gap-2"><CardTitle>Traffic Over Time</CardTitle>
        <select aria-label="Network interface" value={nic?.name ?? ''} disabled={!nics?.length} onChange={event => setInterfaceName(event.target.value)}>
          {!nics?.length && <option value="">Chưa có interface</option>}
          {nics?.map(item => <option key={item.name} value={item.name}>{item.name}</option>)}
        </select>
      </div></CardHeader><CardContent>
        {readPoints.filter(point => point.incoming !== null || point.outgoing !== null).length < 2
          ? <p className="text-fw-muted">{trafficError || resources?.errors.interfaces || (nic ? 'Đang chờ mẫu lưu lượng…' : 'Chưa có dữ liệu lưu lượng.')}</p>
          : <ResponsiveContainer width="100%" height={210}><AreaChart data={readPoints}>
            <CartesianGrid stroke="rgb(var(--fw-line))" strokeDasharray="3 3" />
            <XAxis type="number" domain={['dataMin', 'dataMax']} dataKey="time" tickFormatter={value => new Date(value).toLocaleTimeString()} />
            <YAxis domain={[0, 'auto']} width={70} /><Legend iconType="plainline" />
            <Tooltip contentStyle={chartTooltip} labelFormatter={value => new Date(Number(value)).toLocaleTimeString()} />
            <Area type="linear" dataKey="incoming" name="RX Mbps" stroke="rgb(var(--fw-info))" fill="rgb(var(--fw-info))" fillOpacity={0.15} isAnimationActive={false} />
            <Area type="linear" dataKey="outgoing" name="TX Mbps" stroke="rgb(var(--fw-success))" fill="rgb(var(--fw-success))" fillOpacity={0.15} isAnimationActive={false} />
          </AreaChart></ResponsiveContainer>}
      </CardContent></Card>
      <Card><CardHeader><CardTitle>Protocol Distribution · Visible Sessions</CardTitle></CardHeader><CardContent>
        {!byProtocol.size ? <p className="text-fw-muted">Chưa có phiên để thống kê.</p> : <ResponsiveContainer width="100%" height={210}>
          <BarChart data={Array.from(byProtocol, ([name, count]) => ({ name, count }))}>
            <CartesianGrid stroke="rgb(var(--fw-line))" strokeDasharray="3 3" />
            <XAxis dataKey="name" /><YAxis allowDecimals={false} /><Tooltip contentStyle={chartTooltip} />
            <Bar dataKey="count" name="Sessions" fill="rgb(var(--fw-violet))" isAnimationActive={false} />
          </BarChart>
        </ResponsiveContainer>}
      </CardContent></Card>
    </div>

    <Card><CardContent className="fw-filters flex flex-wrap items-center gap-3">
      <Input className="flex-1" aria-label="Tìm trong trang phiên" placeholder="Tìm IP hoặc ứng dụng trong trang" value={search} onChange={event => setSearch(event.target.value)} />
      <select aria-label="Lọc protocol" value={protocol} onChange={event => { setProtocol(event.target.value); setPage(1); }}>
        <option value="">All Protocols</option>{Object.entries(protocolNames).map(([id, name]) => <option key={id} value={id}>{name}</option>)}
      </select>
      <select aria-label="Lọc state" value={state} onChange={event => { setState(event.target.value); setPage(1); }}>
        <option value="">All States</option>{sessionStates.map(value => <option key={value}>{value}</option>)}
      </select>
      <select aria-label="Lọc hướng kết nối" value={direction} onChange={event => { setDirection(event.target.value); setPage(1); }}>
        <option value="FORWARD">FORWARD</option><option value="IN">IN</option><option value="OUT">OUT</option>
      </select>
      <label className="flex items-center gap-2"><input type="checkbox" checked={grouped && (!snapshot || snapshot.view === 'groups')} disabled={!!snapshot && !snapshot.view} onChange={event => { setGrouped(event.target.checked); setPage(1); }} />Gom nhóm</label>
      <label className="flex items-center gap-2"><input type="checkbox" checked={auto} onChange={event => setAuto(event.target.checked)} />Auto-refresh</label>
    </CardContent></Card>

    <Card><CardHeader><CardTitle className="flex items-center gap-2"><Activity className="h-4 w-4" />Live Sessions{snapshot ? ` (${snapshot.total})` : ''}</CardTitle></CardHeader><CardContent>
      {sessionError && <p role="alert" className="mb-3 text-fw-danger">{sessionError}</p>}
      <div className="overflow-x-auto">
        <table className="text-left"><thead><tr>
          {['Source IP', 'Destination IP', 'Protocol', 'Port', 'State', 'Bytes', 'Duration', 'Application', 'Actions'].map(label => <th key={label}>{label}</th>)}
        </tr></thead><tbody>
          {visible.map(row => {
            const g = groupFor(row);
            const open = () => g ? setDetail({row, group:g, filters:query}) : setSelected(row);
            return <tr key={g?.id ?? row.session_id}>
              <td className="font-mono">{row.original_tuple.src_ip}{g ? <button className="block text-fw-info hover:underline" onClick={open}>{g.count} phiên · {g.source_ports} cổng</button> : !!row.original_tuple.src_port && <span className="block text-fw-muted">:{row.original_tuple.src_port}</span>}</td><td className="font-mono">{row.original_tuple.dst_ip}</td>
              <td><Badge variant="outline">{protocolName(row.protocol)}</Badge></td><td>{row.original_tuple.dst_port ?? '—'}</td>
              <td>{g ? <div className="flex gap-1 flex-wrap">{Object.entries(g.states).map(([s,n]) => <Badge key={s} variant="outline" className={badgeColors[s]}>{s} ×{n}</Badge>)}</div> : <Badge variant="outline" className={badgeColors[row.state]}>{row.state || '—'}</Badge>}</td>
              <td>{formatBytes(g ? groupBytes(g) : totalBytes(row))}</td><td title={`Tính đến lần lấy dữ liệu: ${snapshot?.snapshot_time ?? '—'}. ESTABLISHED không quy định tuổi tối thiểu của kết nối.`}>{duration(row, snapshot?.snapshot_time)}</td>
              <td>{g ? <button className="underline" onClick={open}>Theo phiên</button> : <span title={applicationHint(row)}>{applicationLabel(row)}</span>}</td>
              <td><Button variant="ghost" size="icon" aria-label={g ? 'Xem nhóm phiên' : `Xem chi tiết ${row.session_id}`} onClick={open}><Eye /></Button></td>
            </tr>;
          })}
          {!visible.length && <tr><td colSpan={9} className="text-fw-muted">{sessionError ? 'Chưa đọc được phiên.' : !snapshot ? 'Đang tải phiên…' : state === 'CLOSED' ? 'Phiên CLOSED không nằm trong danh sách phiên đang hoạt động.' : 'Không có phiên phù hợp.'}</td></tr>}
        </tbody></table>
      </div>
      <div className="mt-4 flex items-center justify-between gap-2 flex-wrap">
        <span className="text-fw-muted">Trang {page} · {visible.length}/{rows.length} dòng hiển thị{snapshot ? ` · ${snapshot.total} phiên khớp bộ lọc API` : ''}</span>
        <div className="flex gap-2"><Button variant="outline" disabled={page <= 1} onClick={() => setPage(value => value - 1)}>Trang trước</Button>
          <Button variant="outline" disabled={!snapshot?.has_more} onClick={() => setPage(value => value + 1)}>Trang sau</Button></div>
      </div>
    </CardContent></Card>
    {detail && <GroupDialog {...detail} onClose={() => setDetail(null)} />}
    {selected && <SessionDialog key={selected.session_id} row={selected} onClose={() => setSelected(null)} />}
  </div>;
}
