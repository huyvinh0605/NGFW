"use client";
import { useEffect, useRef, useState } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Area, AreaChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { useDashboard } from "@/lib/live-query";
import { TrafficPoint, freshResources, percent } from '@/lib/dashboard';

function ResourceBar({ name, value, color }: { name: string; value?: number | null; color: string }) {
  const displayed = percent(value);
  return <div className="space-y-1">
    <div className="flex justify-between"><span>{name}</span><span>{displayed === null ? 'Chưa có dữ liệu' : `${displayed.toFixed(1)}%`}</span></div>
    <div className="h-2 bg-fw-hover rounded-sm" role="progressbar" aria-label={name} aria-valuemin={0} aria-valuemax={100} aria-valuenow={displayed ?? undefined} aria-valuetext={displayed === null ? 'Chưa có dữ liệu' : `${displayed}%`}>
      {displayed !== null && <div className={`h-full rounded-sm ${color}`} style={{ width: `${displayed}%` }} />}
    </div>
  </div>;
}
function uptime(value?: number | null) {
  if (value == null) return '—';
  return `${Math.floor(value / 86400)}d ${Math.floor(value % 86400 / 3600)}h ${Math.floor(value % 3600 / 60)}m`;
}
export default function Dashboard() {
  const {data, error, loading} = useDashboard();
  const [nic, setNic] = useState('');
  const [points, setPoints] = useState<TrafficPoint[]>([]);
  const lastSample = useRef('');
  const resources = freshResources(data);
  const counters = data?.counters;
  useEffect(() => {
    if (!data) { setPoints([]); lastSample.current = ''; return; }
    const resource = freshResources(data);
    if (!resource) { setPoints([]); lastSample.current = ''; return; }
    const item = resource.interfaces.find(item => item.name === nic);
    if (!item) {
      setNic((resource.interfaces.find(item => item.name !== 'lo') ?? resource.interfaces[0])?.name ?? '');
      setPoints([]);
      lastSample.current = '';
      return;
    }
    const key = `${nic}/${item?.index}/${resource.sampled_at}`;
    if (key === lastSample.current) return;
    const changedIndex = lastSample.current && lastSample.current.split('/')[1] !== String(item?.index);
    lastSample.current = key;
    const safe = (v: number | null | undefined) => typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : null;
    setPoints(old => [...(changedIndex ? [] : old.slice(-119)), { time: Date.parse(resource.sampled_at), incoming: safe(item?.rx_mbps), outgoing: safe(item?.tx_mbps) }]);
  }, [data, nic]);

  const health = data?.runtime_health?.status;
  return <div className="space-y-4">
    <div className="flex items-center justify-between gap-3 flex-wrap">
      <h1>Dashboard</h1>
      <div className="text-fw-muted">{data ? `Engine: ${health || 'chưa rõ'}` : loading ? 'Đang đọc NGFW…' : 'Chưa có dữ liệu trực tiếp'} · Uptime: {uptime(resources?.uptime_seconds)}</div>
    </div>
    {error && <p role="alert" className="text-fw-danger">{error}</p>}
    {data && (Object.keys(data.errors).length > 0 || !resources || Object.keys(resources.errors).length > 0) && <p role="status" className="text-fw-warning">Một số nguồn dữ liệu chưa sẵn sàng: {Object.values(data.errors).join('; ')} {resources ? Object.values(resources.errors).join('; ') : 'Tài nguyên chưa có mẫu mới.'}</p>}
    <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
      {[
        { title: 'Active Connections', value: counters?.active_connections },
        { title: 'Blocked Threats', value: counters ? counters.m3_blocked_events + counters.waf_blocked_requests : null },
        { title: 'Allowed Connections', value: counters?.allowed_connections },
      ].map(({ title, value }) => <Card key={title}><CardHeader><CardTitle>{title}</CardTitle></CardHeader><CardContent><div className="text-2xl font-semibold">{value?.toLocaleString() ?? '—'}</div></CardContent></Card>)}
    </div>
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      <Card><CardHeader><CardTitle>System Resources</CardTitle></CardHeader><CardContent className="space-y-5">
        <ResourceBar name="CPU Usage" value={resources?.cpu_percent} color="bg-fw-info" />
        <ResourceBar name="Memory Usage" value={resources?.memory?.percent} color="bg-fw-success" />
        <ResourceBar name="Disk Usage" value={resources?.disk?.percent} color="bg-fw-warning" />
      </CardContent></Card>
      <Card><CardHeader><div className="flex items-center justify-between gap-2 flex-wrap"><CardTitle>Traffic Monitor</CardTitle>
        <select aria-label="Traffic interface" value={nic} disabled={!resources?.interfaces.length} onChange={event => { setNic(event.target.value); setPoints([]); lastSample.current = ''; }}>
          {!nic && <option value="">Chưa có interface</option>}
          {resources?.interfaces.map(item => <option key={item.name} value={item.name}>{item.name}</option>)}
        </select></div></CardHeader><CardContent>
        {!nic || points.filter(point => point.incoming !== null || point.outgoing !== null).length < 2 ? <div className="h-[200px] flex items-center justify-center text-fw-muted">{!data ? 'Chưa có dữ liệu lưu lượng.' : nic ? 'Đang chờ hai mẫu lưu lượng hợp lệ…' : 'VM chưa trả danh sách interface.'}</div> :
          <ResponsiveContainer width="100%" height={200}><AreaChart data={points}>
            <CartesianGrid stroke="rgb(var(--fw-line))" strokeDasharray="3 3" />
            <XAxis type="number" domain={['dataMin', 'dataMax']} dataKey="time" tickFormatter={value => new Date(value).toLocaleTimeString()} />
            <YAxis domain={[0, 'auto']} unit=" Mbps" width={80} />
            <Legend iconType="plainline" />
            <Tooltip labelFormatter={value => new Date(Number(value)).toLocaleTimeString()} contentStyle={{ background:'rgb(var(--fw-panel))', border:'1px solid rgb(var(--fw-line))' }} />
            <Area type="linear" dataKey="incoming" name="RX Mbps" stroke="rgb(var(--fw-info))" fill="rgb(var(--fw-info))" fillOpacity={0.15} connectNulls={false} isAnimationActive={false} />
            <Area type="linear" dataKey="outgoing" name="TX Mbps" stroke="rgb(var(--fw-success))" fill="rgb(var(--fw-success))" fillOpacity={0.15} connectNulls={false} isAnimationActive={false} />
          </AreaChart></ResponsiveContainer>}
      </CardContent></Card>
    </div>
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      {['Threat Protection', 'Applications', 'Top Sources', 'Top Destinations', 'Recent Logs'].map(title => <Card key={title}><CardHeader><CardTitle>{title}</CardTitle></CardHeader><CardContent className="text-fw-muted">Chưa nối nguồn dữ liệu thật cho mục này.</CardContent></Card>)}
    </div>
  </div>;
}
