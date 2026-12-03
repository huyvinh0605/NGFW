import { useEffect, useRef, useState } from "react";
import { api, APIError, errorMessage } from "./api";
import { formatEndpoint } from "./eventData";
import { retainSessionUpdates, sessionUpdatePage, updateFieldNames, updateValue, type SessionDelta } from "./sessionUpdates";
import type { Session } from "./types";

type CounterKey = "bytesUp" | "bytesDown" | "packetsUp" | "packetsDown";

export type SessionSample = {
  at: number; state: string; source: string; destination: string; kind: string; started: string;
  application: string; policy: string; decision: string; inspection: string;
  counters: boolean; bytesUp: number; bytesDown: number; packetsUp: number; packetsDown: number;
  availability?: Record<CounterKey, boolean>;
};

// Current/previous samples are separate from the short-lived sparse updates.
// Neither cache stores payloads or creates global runtime notifications.
export function sessionSample(s: Session, at: number): SessionSample {
  return { at, state: s.tcp_state, source: formatEndpoint(s.client_ip, s.client_port), destination: formatEndpoint(s.server_ip, s.server_port),
    kind: s.connection_type ?? "Unavailable", started: s.start_time, application: s.application_available ? s.application : "Unavailable",
    policy: s.policy_id || "—", decision: s.decision || s.decision_status,
    inspection: s.inspection ? `${s.inspection.mode} · ${s.inspection.state}` : "Unavailable",
    counters: s.counters_available, bytesUp: s.bytes_up, bytesDown: s.bytes_down, packetsUp: s.packets_up, packetsDown: s.packets_down,
    availability: {
      bytesUp: s.counter_availability?.bytes_up ?? s.counters_available,
      bytesDown: s.counter_availability?.bytes_down ?? s.counters_available,
      packetsUp: s.counter_availability?.packets_up ?? s.counters_available,
      packetsDown: s.counter_availability?.packets_down ?? s.counters_available,
    } };
}

function counterAvailable(sample: SessionSample | null, key: CounterKey): boolean {
  return sample?.availability?.[key] ?? sample?.counters ?? false;
}

export function counterChange(current: SessionSample, previous: SessionSample | null, key: CounterKey): string {
  if (!previous || !counterAvailable(current, key) || !counterAvailable(previous, key)) return "—";
  const delta = current[key] - previous[key];
  if (delta < 0) return "Bộ đếm thay đổi mốc";
  return `+${delta.toLocaleString("vi-VN")}`;
}

function time(at: number): string {
  return new Intl.DateTimeFormat("vi-VN", { timeStyle: "medium", timeZone: "Asia/Bangkok" }).format(at) + " UTC+7";
}

export function SessionWatch({ sessionID, onStop }: { sessionID: string; onStop: () => void }) {
  const [samples, setSamples] = useState<{ current: SessionSample | null; previous: SessionSample | null }>({ current: null, previous: null });
  const [error, setError] = useState("");
  const [missing, setMissing] = useState(false);
  const [paused, setPaused] = useState(false);
  const [refresh, setRefresh] = useState(0);
  const [updates, setUpdates] = useState<SessionDelta[]>([]);
  const [gap, setGap] = useState(false);
  const cursor = useRef({ stream: "", after: "0" });
  useEffect(() => {
    if (!updates.length) return;
    const prune = () => setUpdates(rows => rows.filter(row => row.expiresAt > Date.now()));
    const timer = window.setTimeout(prune, Math.max(0, Math.min(...updates.map(row => row.expiresAt)) - Date.now()));
    document.addEventListener?.("visibilitychange", prune);
    return () => { window.clearTimeout(timer); document.removeEventListener?.("visibilitychange", prune); };
  }, [updates]);
  useEffect(() => {
    if (paused) return;
    let stopped = false, timer: number | undefined;
    const controller = new AbortController();
    const read = async () => {
      if (document.hidden) { timer = window.setTimeout(() => void read(), 5000); return; }
      let terminal = false;
      try {
        const readPage = async (after: string) => {
          const start = Date.now();
          const raw = await api(`/api/v1/sessions/${encodeURIComponent(sessionID)}/updates?after=${after}`, { signal: controller.signal });
          return sessionUpdatePage(raw, sessionID, Date.now(), Date.now() - start);
        };
        let page = await readPage(cursor.current.after);
        if (stopped) return;
        const reset = Boolean(cursor.current.stream && cursor.current.stream !== page.stream);
        if (reset && cursor.current.after !== "0") page = await readPage("0");
        if (stopped) return;
        cursor.current = { stream: page.stream, after: page.next };
        const next = sessionSample(page.session, Date.now());
        setSamples(s => ({ previous: reset ? null : s.current, current: next })); setError(""); setMissing(false);
        setUpdates(rows => retainSessionUpdates(reset ? [] : rows, page.items, Date.now()));
        setGap(page.gap || reset);
      } catch (e) {
        if (stopped) return;
        terminal = e instanceof APIError && e.status === 404;
        setMissing(terminal); setError(terminal ? "Session không còn trong bảng hiện tại hoặc đã hết thời gian lưu. Các mẫu bên dưới là lần đọc trước; không tự kết luận session đã đóng." : errorMessage(e));
      } finally {
        if (!stopped && !terminal) timer = window.setTimeout(() => void read(), 5000);
      }
    };
    void read();
    return () => { stopped = true; controller.abort(); if (timer !== undefined) window.clearTimeout(timer); };
  }, [sessionID, paused, refresh]);
  const { current, previous } = samples;
  const fields: [string, keyof Pick<SessionSample, "state" | "kind" | "source" | "destination" | "application" | "policy" | "decision" | "inspection">][] = [
    ["Trạng thái", "state"], ["Loại kết nối", "kind"], ["Nguồn", "source"], ["Đích", "destination"], ["Ứng dụng", "application"], ["Policy", "policy"], ["Decision", "decision"], ["Inspection", "inspection"],
  ];
  const counters: [string, "bytesUp" | "bytesDown" | "packetsUp" | "packetsDown"][] = [["Byte original", "bytesUp"], ["Byte reply", "bytesDown"], ["Packet original", "packetsUp"], ["Packet reply", "packetsDown"]];
  return <section className="panel compact session-watch" aria-label="Theo dõi session">
    <div className="panel-heading"><div><h2>Theo dõi session</h2><p className="mono">{sessionID}</p></div><div className="event-actions">
      <button className="button button-ghost" onClick={() => setPaused(v => !v)}>{paused ? "Tiếp tục theo dõi" : "Tạm dừng theo dõi"}</button>
      <button className="button button-ghost" disabled={paused} onClick={() => setRefresh(v => v + 1)}>Đọc lại session</button>
      <button className="button button-ghost" onClick={onStop}>Dừng theo dõi</button>
    </div></div>
    <p className="muted">Đọc khoảng 5 giây/lần. Engine chỉ lấy thay đổi của session đang được theo dõi, gộp tối đa một bản ghi/giây và giữ 10 giây. Không đưa cập nhật này vào bảng event chung. Tạm dừng bảng bên dưới không dừng phần theo dõi này.</p>
    {current && <p className="muted">Session bắt đầu: {Number.isFinite(Date.parse(current.started)) ? new Intl.DateTimeFormat("vi-VN", { dateStyle: "short", timeStyle: "medium", timeZone: "Asia/Bangkok" }).format(Date.parse(current.started)) + " UTC+7" : "Unavailable"}.</p>}
    {error && <p className="event-warning" role="status">{error}</p>}
    {!current && !error && <p className="muted">Đang đọc session…</p>}
    {current && <><p className="muted">{paused ? "Đang tạm dừng" : missing ? "Không còn dữ liệu hiện tại" : error ? "Đọc bị lỗi" : "Đang theo dõi"} · mẫu mới nhất {time(current.at)}{previous ? ` · cách mẫu trước ${((current.at - previous.at) / 1000).toFixed(1)} giây` : ""}</p>
      <div className="table-scroll"><table><thead><tr><th>Trường</th><th>Mẫu trước {previous ? time(previous.at) : ""}</th><th>Mẫu mới nhất {time(current.at)}</th><th>Chênh lệch</th></tr></thead><tbody>
        {fields.map(([label, key]) => <tr key={key} className={previous && previous[key] !== current[key] ? "session-field-changed" : undefined}><td>{label}</td><td>{previous?.[key] ?? "—"}</td><td>{current[key]}</td><td>{previous && previous[key] !== current[key] ? "Đã thay đổi" : "—"}</td></tr>)}
        {counters.map(([label, key]) => <tr key={key} className={previous && counterAvailable(previous, key) && counterAvailable(current, key) && previous[key] !== current[key] ? "session-field-changed" : undefined}><td>{label}</td><td>{previous && counterAvailable(previous, key) ? previous[key].toLocaleString("vi-VN") : "—"}</td><td>{counterAvailable(current, key) ? current[key].toLocaleString("vi-VN") : "Unavailable"}</td><td>{counterChange(current, previous, key)}</td></tr>)}
      </tbody></table></div></>}
    <div className="session-update-history" aria-label="Cập nhật còn hạn">
      <h3>{updates.length} cập nhật còn hạn · tối đa 10 giây</h3>
      <p className="muted">Session ID ở đầu nhóm liên kết mọi dòng bên dưới. Mỗi dòng chỉ chứa trường thay đổi và giá trị mới; hết hạn sẽ tự xóa kể cả khi tạm dừng. Hai mẫu so sánh bên trên vẫn được giữ khi đang mở.</p>
      {gap && <p className="event-warning">Nguồn theo dõi đã reset hoặc có cập nhật hết hạn/bị loại trước khi đọc; lịch sử không đầy đủ.</p>}
      {updates.length ? <div className="table-scroll"><table><thead><tr><th>Thời gian</th><th>Trường thay đổi → giá trị mới</th></tr></thead><tbody>{updates.map(row => <tr key={row.sequence}><td>{time(Date.parse(row.at))}</td><td>{Object.entries(row.changes).map(([key, value]) => <span className="session-update-field" key={key}>{updateFieldNames[key]} → <strong>{updateValue(key, value)}</strong></span>)}</td></tr>)}</tbody></table></div> : <p className="muted">Chưa có thay đổi còn hạn. Không tạo bản ghi nếu các trường không đổi.</p>}
    </div>
    <p className="muted">Đây là các thay đổi đã quan sát, không phải toàn bộ packet hay mọi trạng thái trung gian. Không có lịch sử trước khi bắt đầu theo dõi. Đóng theo dõi giải phóng dữ liệu trên browser; engine tự bỏ nhóm sau 15 giây không được đọc.</p>
  </section>;
}
