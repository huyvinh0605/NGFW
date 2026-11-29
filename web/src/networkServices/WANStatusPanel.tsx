import { useEffect, useState } from "react";
import { errorMessage } from "../api";
import { fetchWANStatus, type RoutingStatusPage } from "./routingStatus";

export function WANStatusPanel({ token, generation }: { token: string; generation: number }) {
  const [data, setData] = useState<RoutingStatusPage>();
  const [error, setError] = useState("");
  const [now, setNow] = useState(Date.now);

  useEffect(() => {
    const controller = new AbortController();
    let nextRead: ReturnType<typeof setTimeout>;
    const read = async () => {
      try {
        const snapshot = await fetchWANStatus(token, generation, controller.signal);
        if (!controller.signal.aborted) {
          setNow(Date.now());
          setData(snapshot);
          setError("");
        }
      } catch (e) {
        if (!controller.signal.aborted) {
          setData(undefined);
          setError(errorMessage(e));
        }
      } finally {
        if (!controller.signal.aborted) nextRead = setTimeout(() => void read(), 5000);
      }
    };
    void read();
    const clock = setInterval(() => setNow(Date.now()), 1000);
    return () => {
      controller.abort();
      clearTimeout(nextRead);
      clearInterval(clock);
    };
  }, [token, generation]);

  const age = data ? now - Date.parse(data.snapshot_time) : 0;
  const stale = age >= 10000 || age < -2000;
  return <section className="panel">
    <div className="panel-heading"><div><h2>WAN Failover · Running</h2><p>Tuyến BGP được chọn cho từng prefix trong bảng main của kernel.</p></div></div>
    {error && <p className="inline-error" role="alert">{error}</p>}
    {!error && !data && <p className="field-hint" role="status">Đang đọc trạng thái WAN…</p>}
    {data && <>
      <p role="status"><strong>{stale ? "UNKNOWN · dữ liệu cũ" : data.status.state}</strong> · Running v{data.generation}
        {data.status.reason_code && ` · ${data.status.reason_code}`}</p>
      {data.truncated && <p className="inline-error">Ảnh chụp đạt giới hạn dữ liệu.</p>}
      {data.items.length > 0 ? <div className="table-scroll"><table className="data-table">
        <thead><tr><th>Đường WAN</th><th>Interface</th><th>BGP peer</th><th>BGP</th><th>BFD</th><th>TCP probe</th><th>Prefix đang đi qua</th><th>Đổi trạng thái</th></tr></thead>
        <tbody>{data.items.map(({ wan_path: path }) => path && <tr key={path.id}>
          <td>{path.id}</td><td>{path.interface_id}</td><td>{path.neighbor_id}</td>
          <td>{stale || path.stale ? "UNKNOWN" : path.bgp_state}</td>
          <td>{stale || path.stale ? "UNKNOWN" : path.bfd_state}</td>
          <td title={path.probe_reason}>{stale || path.stale ? "UNKNOWN" : path.probe_state}</td>
          <td title={path.reason}>{stale || path.stale || !path.selection_known ? "Chưa xác nhận" : path.selected_prefixes.join(", ") || "Chưa được chọn"}</td>
          <td>{path.last_transition}</td>
        </tr>)}</tbody>
      </table></div> : <p className="field-hint">{data.status.configured ? "Chưa có quan sát cho đường WAN." : "WAN Failover chưa được bật trong Running."}</p>}
    </>}
  </section>;
}
