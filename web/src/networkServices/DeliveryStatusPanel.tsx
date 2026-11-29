import { useEffect, useState } from "react";
import { errorMessage } from "../api";
import { fetchDeliveryStatus, routingRow, type DeliveryView, type RoutingStatusPage } from "./routingStatus";

const titles = { services: "Dịch vụ", backends: "Backend", servers: "Máy chủ" } as const;
const columns: Record<DeliveryView, Array<[string, string]>> = {
  services: [["listen_address", "Địa chỉ nghe"], ["port", "Cổng"], ["mode", "Mode"], ["state", "Trạng thái"], ["active_connections", "Đang kết nối"], ["total_connections", "Tổng kết nối"], ["requests", "Request"]],
  backends: [["algorithm", "Thuật toán"], ["state", "Trạng thái"], ["available_servers", "Máy chủ khả dụng"], ["active_connections", "Đang kết nối"]],
  servers: [["backend_id", "Backend"], ["address", "Địa chỉ"], ["port", "Cổng"], ["health", "Health"], ["active_connections", "Đang kết nối"], ["total_connections", "Tổng kết nối"]],
  groups: [["interface_id", "Interface"], ["vrid", "VRID"], ["priority", "Priority"], ["state", "Vai trò"], ["addresses", "VIP"], ["vip_present", "VIP trên NIC"], ["last_transition", "Đổi trạng thái"]],
};

export function DeliveryStatusPanel({ subsystem, token, generation }: { subsystem: "ha" | "load-balancer"; token: string; generation: number }) {
  const ha = subsystem === "ha";
  const title = ha ? "HA / VRRP" : "HAProxy";
  const [selection, setSelection] = useState<DeliveryView>("services");
  const view = ha ? "groups" : selection;
  const [cursor, setCursor] = useState("");
  const [now, setNow] = useState(Date.now);
  const [result, setResult] = useState<{ view: DeliveryView; cursor: string; data?: RoutingStatusPage; error?: string }>();
  const current = result?.view === view && result.cursor === cursor ? result : undefined;

  useEffect(() => {
    const controller = new AbortController();
    let next: ReturnType<typeof setTimeout>;
    const read = async () => {
      try {
        const data = await fetchDeliveryStatus(token, view, cursor, generation, controller.signal);
        if (!controller.signal.aborted) {
          setNow(Date.now());
          setResult({ view, cursor, data });
        }
      } catch (e) {
        if (!controller.signal.aborted) setResult({ view, cursor, error: errorMessage(e) });
      } finally {
        if (!controller.signal.aborted && !cursor) next = setTimeout(() => void read(), ha ? 2000 : 5000);
      }
    };
    void read();
    const clock = setInterval(() => setNow(Date.now()), 1000);
    return () => {
      clearTimeout(next);
      clearInterval(clock);
      controller.abort();
    };
  }, [token, view, cursor, generation, ha]);

  const data = current?.data;
  const age = data ? now - Date.parse(data.snapshot_time) : 0;
  const stale = age >= (ha ? 5000 : 10000) || age < -2000;
  return <section className="panel">
    <div className="panel-heading"><div><h2>{title} · Running</h2></div>
      {!ha && <label>Hiển thị<select value={view} onChange={e => { setSelection(e.target.value as DeliveryView); setCursor(""); }}>
        {Object.entries(titles).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
      </select></label>}
    </div>
    {current?.error && <p className="inline-error" role="alert">{current.error}</p>}
    {!current && <p className="field-hint" role="status">Đang đọc trạng thái {title}…</p>}
    {data && <>
      <p role="status"><strong>{stale ? "UNKNOWN · dữ liệu cũ" : data.status.state}</strong> · Running v{data.generation}
        {data.status.reason_code && ` · ${data.status.reason_code}`}</p>
      {data.truncated && <p className="inline-error">Ảnh chụp đạt giới hạn dữ liệu.</p>}
      {data.items.length > 0 ? <div className="table-scroll"><table className="data-table">
        <thead><tr><th>ID</th>{columns[view].map(([key, label]) => <th key={key}>{label}</th>)}</tr></thead>
        <tbody>{data.items.map(item => {
          const row = routingRow(item)!;
          return <tr key={row.id}><td>{row.id}</td>{columns[view].map(([key]) => {
            const value = row[key];
            const shown = (stale || row.stale) && ["state", "health", "vip_present"].includes(key)
              ? "UNKNOWN" : typeof value === "boolean" ? (value ? "Có" : "Không") :
                value == null ? "—" : Array.isArray(value) ? value.join(", ") : String(value);
            return <td key={key} title={row.reason}>{shown}</td>;
          })}</tr>;
        })}</tbody>
      </table></div> : <p className="field-hint">{data.status.configured ? "Chưa có bản ghi trong ảnh chụp." : `${title} chưa được bật trong Running.`}</p>}
      {data.has_more && <button type="button" className="button button-ghost" onClick={() => setCursor(data.next_cursor!)}>Trang tiếp theo</button>}
    </>}
    {cursor && <button type="button" className="button button-ghost" onClick={() => setCursor("")}>Về trạng thái hiện tại</button>}
  </section>;
}
