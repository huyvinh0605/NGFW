import { useEffect, useState } from "react";
import { errorMessage } from "../api";
import { fetchRoutingStatus, peerRoutingView, routingRow, routingStatusViews, type RoutingRecord, type RoutingStatusPage, type RoutingView } from "./routingStatus";

const columns: Record<RoutingView, Array<[string, string]>> = {
  "ospf-neighbors": [["router_id", "Router ID"], ["address", "Địa chỉ"], ["interface_id", "Interface"], ["area", "Area"], ["state", "State"], ["dead_remaining_ms", "Dead (ms)"], ["uptime_seconds", "Uptime (s)"]],
  "ospf-interfaces": [["interface_id", "Interface"], ["area", "Area"], ["state", "State"], ["network_type", "Network type"], ["cost", "Cost"], ["neighbor_count", "Neighbors"], ["passive", "Passive"]],
  "bgp-neighbors": [["address", "Peer"], ["interface_id", "Interface"], ["state", "State"], ["local_asn", "Local AS"], ["remote_asn", "Remote AS"], ["accepted_prefixes", "Accepted"], ["advertised_prefixes", "Advertised"], ["shutdown", "Shutdown"]],
  bfd: [["address", "Peer"], ["local_address", "Local"], ["interface_id", "Interface"], ["state", "State"], ["transmit_ms", "TX (ms)"], ["receive_ms", "RX (ms)"], ["multiplier", "Multiplier"]],
  routes: [["prefix", "Prefix"], ["source", "Nguồn"], ["protocol", "Protocol"], ["metric", "Metric"], ["selected", "Selected"], ["installed", "Installed"], ["nexthops", "Next hops"], ["owner", "Owner"]],
  "bgp-accepted": [], "bgp-advertised": [], "bgp-received": [],
};
const routeColumns: Array<[string, string]> = [["prefix", "Prefix"], ["source", "Nguồn RIB"], ["metric", "MED"], ["nexthops", "Next hops"]];
function display(row: RoutingRecord, key: string): string {
  if (key === "metric" && !row.metric_reported) return "Chưa báo cáo";
  const v = row[key];
  if (key === "nexthops" && Array.isArray(v)) return v.map(n => `${String(n.gateway || "connected")} · ${String(n.interface_id || "—")}${n.active ? " · active" : ""}`).join("; ") || "—";
  return typeof v === "boolean" ? (v ? "Có" : "Không") : typeof v === "string" || typeof v === "number" ? String(v) : "—";
}

export function RoutingStatusPanel({ token, generation, peers }: { token: string; generation: number; peers: string[] }) {
	const [now, setNow] = useState(Date.now());
	useEffect(() => { const timer = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(timer); }, []);
  const [view, setView] = useState<RoutingView>("ospf-neighbors"), [peer, setPeer] = useState("");
  const [cursor, setCursor] = useState(""), [revision, setRevision] = useState(0), [paused, setPaused] = useState(false);
  const [result, setResult] = useState<{ identity: string; data: RoutingStatusPage }>(), [error, setError] = useState("");
  const selectedPeer = peers.includes(peer) ? peer : peers[0] ?? "";
  const identity = JSON.stringify([token, generation, view, peerRoutingView(view) ? selectedPeer : "", cursor]);
  const data = result?.identity === identity ? result.data : undefined;
  useEffect(() => {
    let active = true, controller: AbortController | undefined, timer: ReturnType<typeof setTimeout> | undefined;
    setError(""); setResult(undefined);
    if (!generation || peerRoutingView(view) && !selectedPeer) return;
    const load = async () => {
      controller = new AbortController();
      try {
        const value = await fetchRoutingStatus(token, view, selectedPeer, cursor, generation, controller.signal);
        if (active) { setNow(Date.now()); setResult({ identity, data: value }); setError(""); }
      } catch (e) { if (active && !controller.signal.aborted) { setError(errorMessage(e)); setResult(undefined); } }
      finally { if (active && !paused && !cursor) timer = setTimeout(() => void load(), 5000); }
    };
    void load();
    return () => { active = false; controller?.abort(); if (timer) clearTimeout(timer); };
  }, [identity, revision, paused]);
  const refresh = () => { setCursor(""); setRevision(n => n + 1); };
  // The UI timer has 1s resolution and appliance/browser clocks can differ
  // slightly. A fresh response must not flash UNKNOWN between timer ticks.
  // Large future timestamps and the existing 10s expiry still fail closed.
  const stale = !!data && (now - Date.parse(data.snapshot_time) >= 10000 || Date.parse(data.snapshot_time) - now > 2000 || data.items.some(i => routingRow(i)?.stale));
  const tableColumns = peerRoutingView(view) ? routeColumns : columns[view];
  return <section className="panel">
    <div className="panel-heading"><div><h2>Dynamic Routing · Running</h2><p>Trạng thái OSPF, BGP, BFD và route do FRR báo cáo.</p></div>
      <div className="panel-heading-actions"><button type="button" className="button button-ghost" onClick={() => setPaused(x => !x)}>{paused ? "Tiếp tục đọc routing" : "Tạm dừng đọc routing"}</button><button type="button" className="button button-ghost" onClick={refresh}>Làm mới routing</button></div>
    </div>
    <div className="m5-status-filters">
      <label>Hiển thị<select aria-label="Routing view" value={view} onChange={e => { setView(e.target.value as RoutingView); setCursor(""); }}>{Object.entries(routingStatusViews).map(([id, title]) => <option key={id} value={id}>{title}</option>)}</select></label>
      {peerRoutingView(view) && <label>BGP peer<select aria-label="Routing peer" value={selectedPeer} onChange={e => { setPeer(e.target.value); setCursor(""); }}>{peers.length ? peers.map(id => <option key={id}>{id}</option>) : <option value="">Chưa có peer trong Running</option>}</select></label>}
    </div>
    {error && <p className="inline-error" role="alert">{error} Bấm Làm mới routing để đọc ảnh chụp mới.</p>}
    {!error && !data && <p className="field-hint" role="status">{peerRoutingView(view) && !selectedPeer ? "Chọn peer đã cấu hình trong Running để xem RIB." : "Đang đọc trạng thái routing…"}</p>}
    {data && <>
      <p role="status"><strong>{stale ? "UNKNOWN · dữ liệu cũ" : data.status.state}</strong> · Running v{data.generation} · {data.snapshot_time} {data.status.reason_code && `· ${data.status.reason_code}`}</p>
      <p className="field-hint">Cấu hình đã áp dụng: {data.status.applied && !stale ? "Có" : "Chưa xác nhận"}. Giao thức hoạt động: {data.status.operational && !stale ? "Có" : "Chưa xác nhận"}. {cursor && "Đang giữ ảnh chụp để phân trang; bấm Làm mới routing để tiếp tục đọc mới."}</p>
      {data.truncated && <p className="inline-error">Nguồn báo thiếu dữ liệu; không coi bảng này là toàn bộ kết quả.</p>}
      <div className="table-scroll"><table className="data-table"><thead><tr>{tableColumns.map(([key, label]) => <th key={key}>{label}</th>)}<th>Độ mới</th></tr></thead><tbody>
        {data.items.map(item => { const row = routingRow(item)!; return <tr key={row.id}>{tableColumns.map(([key]) => <td key={key}>{display(row, key)}</td>)}<td>{stale || row.stale ? "Cũ" : row.observed_at}</td></tr>; })}
        {!data.items.length && <tr><td colSpan={tableColumns.length + 1}>Chưa có bản ghi trong ảnh chụp này.</td></tr>}
      </tbody></table></div>
      <button type="button" className="button button-ghost" disabled={!data.has_more} onClick={() => setCursor(data.next_cursor ?? "")}>Trang routing tiếp theo</button>
      {peerRoutingView(view) && <p className="field-hint">Các bảng BGP RIB không chứng minh route đã được cài vào kernel. Xem Selected/Installed trong Routing table; BGP received cần bật retain received routes.</p>}
    </>}
  </section>;
}
