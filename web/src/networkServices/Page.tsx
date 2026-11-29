import { useEffect, useRef, useState, type ReactNode } from "react";
import { errorMessage } from "../api";
import type { ConfigExport, NGFWConfig } from "../types";
import { fetchNetworkServicesCapabilities } from "./api";
import { NetworkServicesEditor } from "./Editor";
import { RoutingStatusPanel } from "./RoutingStatusPanel";
import { WANStatusPanel } from "./WANStatusPanel";
import { DeliveryStatusPanel } from "./DeliveryStatusPanel";
import { mutationSupported, networkFingerprint, replaceNetworkServices, validateNetworkDraft, type FieldIssue } from "./model";
import type { NetworkServicesCapabilities, NetworkServicesConfig } from "./types";

export type ConfigActions = {
  config: ConfigExport | null; dirty: boolean; comment: string; onComment: (value: string) => void;
  busy: string; disabled: boolean; onValidate: () => Promise<void>; onCommit: () => Promise<void>; onRollback: () => Promise<void>;
};
export type NetworkServicesPageProps = {
  config: ConfigExport | null; token: string;
  onSave: (candidate: NGFWConfig, reportError?: (error: unknown) => void) => Promise<boolean>;
  onValidate: (reportError?: (error: unknown) => void) => Promise<boolean>;
  onCommit: (comment: string) => Promise<boolean>; onRollback: () => Promise<boolean>;
  onOpenAdvanced: () => void; renderActions: (props: ConfigActions) => ReactNode;
};
type Draft = { value: NetworkServicesConfig | null | undefined; base: string };
const newDraft = (c: ConfigExport | null): Draft => ({ value: structuredClone(c?.candidate.network_services), base: networkFingerprint(c?.candidate.network_services) });

export function NetworkServicesPage({ config, token, onSave, onValidate, onCommit, onRollback, onOpenAdvanced, renderActions }: NetworkServicesPageProps) {
  const [draft, setDraft] = useState(() => newDraft(config));
  const [capability, setCapability] = useState<{ token: string; data: NetworkServicesCapabilities }>();
  const [capError, setCapError] = useState("");
  const [capRevision, setCapRevision] = useState(0);
  const [showRouting, setShowRouting] = useState(false);
  const [showWAN, setShowWAN] = useState(false);
  const [delivery, setDelivery] = useState<"load-balancer" | "ha">();
  const [busy, setBusy] = useState("");
  const [comment, setComment] = useState("");
  const [error, setError] = useState("");
  const [issues, setIssues] = useState<FieldIssue[]>([]);
  const inFlight = useRef(false), mounted = useRef(true), saveController = useRef<AbortController>();
  const current = useRef(config); current.current = config;
  const dirty = networkFingerprint(draft.value) !== draft.base;
  const conflict = dirty && !!config && networkFingerprint(config.candidate.network_services) !== draft.base;
  const caps = capability?.token === token ? capability.data : null;
  const candidate = config ? replaceNetworkServices(config.candidate, draft.value) : null;
  const editable = !!candidate && mutationSupported(caps, draft.value);

  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; saveController.current?.abort(); };
  }, []);
  useEffect(() => {
    const controller = new AbortController(); let active = true;
    setCapability(undefined); setCapError(""); saveController.current?.abort();
    void fetchNetworkServicesCapabilities(token, controller.signal).then(data => {
      if (active) setCapability({ token, data });
    }).catch(e => { if (active && !controller.signal.aborted) setCapError(errorMessage(e)); });
    return () => { active = false; controller.abort(); saveController.current?.abort(); };
  }, [token, capRevision]);
  useEffect(() => {
    // Status/config refreshes may change the props. Only an unchanged editor
    // follows them; a dirty M5 draft is never overwritten by a poll.
    if (config && !dirty) setDraft(newDraft(config));
  }, [config, dirty]);
  useEffect(() => {
    if (!dirty) return;
    const leave = (event: BeforeUnloadEvent) => { event.preventDefault(); event.returnValue = ""; };
    window.addEventListener("beforeunload", leave);
    return () => window.removeEventListener("beforeunload", leave);
  }, [dirty]);

  async function save() {
    if (inFlight.current || !editable || !candidate || !dirty || conflict) return;
    const validation = validateNetworkDraft(candidate); setIssues(validation); setError("");
    if (validation.length) return;
    inFlight.current = true; setBusy("save");
    const controller = new AbortController(); saveController.current = controller;
    try {
      // Recheck optional support immediately before PUT. No stale positive
      // cache or failed capability request can authorize a Candidate write.
      const fresh = await fetchNetworkServicesCapabilities(token, controller.signal);
      if (!mounted.current || controller.signal.aborted) return;
      setCapability({ token, data: fresh });
      if (!mutationSupported(fresh, draft.value)) throw new Error("Engine chưa hỗ trợ lưu toàn bộ cấu hình M5 này.");
      const latest = current.current;
      if (!latest || networkFingerprint(latest.candidate.network_services) !== draft.base) throw new Error("Candidate M5 đã thay đổi trên máy chủ. Nạp lại Candidate để tiếp tục.");
      // Merge M5 only into the freshest known Candidate, preserving all other
      // modules and future fields. PUT remains the existing Candidate workflow.
      const ok = await onSave(replaceNetworkServices(latest.candidate, draft.value), e => { if (mounted.current) setError(errorMessage(e)); });
      if (mounted.current && ok) { setDraft({ value: structuredClone(draft.value), base: networkFingerprint(draft.value) }); setIssues([]); }
    } catch (e) { if (mounted.current && !controller.signal.aborted) setError(errorMessage(e)); }
    finally { inFlight.current = false; if (mounted.current) setBusy(""); }
  }
  const actionsDisabled = !config || !editable || dirty || conflict || !!busy;
  async function transaction(kind: "validate" | "commit" | "rollback") {
    if (inFlight.current || actionsDisabled) return;
    if (kind === "commit" && (!config?.candidate_valid || config.candidate_validation_state !== "VALID" || JSON.stringify(config.candidate) === JSON.stringify(config.running))) return;
    inFlight.current = true; setBusy(kind); setError("");
    try {
      const ok = kind === "validate" ? await onValidate(e => { if (mounted.current) setError(errorMessage(e)); }) : kind === "commit" ? await onCommit(comment) : await onRollback();
      if (mounted.current && ok && kind === "commit") setComment("");
    } catch (e) { if (mounted.current) setError(errorMessage(e)); }
    finally { inFlight.current = false; if (mounted.current) setBusy(""); }
  }

  return <div className="page-stack">
    {renderActions({ config, dirty: !!config && JSON.stringify(config.running) !== JSON.stringify(config.candidate), comment, onComment: setComment, busy, disabled: actionsDisabled, onValidate: () => transaction("validate"), onCommit: () => transaction("commit"), onRollback: () => transaction("rollback") })}
    <section className="panel"><div className="panel-heading"><div><h2>Dịch vụ mạng M5</h2><p>Chỉnh sửa → Lưu Candidate → Validate → Commit</p></div><div className="panel-heading-actions">
      <button type="button" className="button button-ghost" disabled={!!busy} onClick={() => setCapRevision(x => x + 1)}>Đọc lại capability</button>
      <button type="button" className="button button-ghost" disabled={!caps?.supported?.includes("routing")} onClick={() => setShowRouting(x => !x)}>{showRouting ? "Đóng trạng thái routing" : "Trạng thái Dynamic Routing"}</button>
      {caps?.supported?.includes("wan") && <button type="button" className="button button-ghost" aria-expanded={showWAN} onClick={() => setShowWAN(x => !x)}>{showWAN ? "Đóng trạng thái WAN" : "Trạng thái WAN Failover"}</button>}
      {caps?.supported?.includes("load-balancer") && <button type="button" className="button button-ghost" aria-expanded={delivery === "load-balancer"} onClick={() => setDelivery(d => d === "load-balancer" ? undefined : "load-balancer")}>Trạng thái HAProxy</button>}
      {caps?.supported?.includes("ha") && <button type="button" className="button button-ghost" aria-expanded={delivery === "ha"} onClick={() => setDelivery(d => d === "ha" ? undefined : "ha")}>Trạng thái HA / VRRP</button>}
      <button type="button" className="button button-ghost" disabled={!!busy} onClick={onOpenAdvanced}>Mở JSON nâng cao</button>
    </div></div>
      {!caps ? <p className="field-hint" role="status">{capError || "Đang đọc khả năng M5 của engine…"}</p> : <p className="field-hint">{mutationSupported(caps, draft.value) ? "Engine hỗ trợ giao dịch cho cấu hình này." : "Chỉ xem: engine chưa hỗ trợ giao dịch M5 cho cấu hình này."} {caps.probed ? "Khả dụng: " + ((caps.available ?? []).join(", ") || "chưa có thành phần") : "Chưa kiểm tra các thành phần đã cài; Commit sẽ chạy preflight."}</p>}
      <p className="field-hint">Thay đổi ở đây chỉ là bản nháp; trạng thái vận hành được kiểm tra sau khi Commit.</p>
    </section>
    {showRouting && config && caps?.supported?.includes("routing") && <RoutingStatusPanel token={token} generation={config.version.version} peers={(config.running.network_services?.routing?.bgp?.neighbors ?? []).map(n => n.id)} />}
    {showWAN && config && caps?.supported?.includes("wan") && <WANStatusPanel key={JSON.stringify([token, config.version.version])} token={token} generation={config.version.version} />}
    {delivery && config && caps?.supported?.includes(delivery) && <DeliveryStatusPanel key={JSON.stringify([delivery, token, config.version.version])} subsystem={delivery} token={token} generation={config.version.version} />}
    {conflict && <p className="inline-error" role="alert">Candidate M5 đã thay đổi trên máy chủ. Bản nháp vẫn được giữ; nạp lại Candidate trước khi lưu.</p>}
    {error && <p className="inline-error" role="alert">{error}</p>}
    {issues.length > 0 && <section className="panel" role="alert"><h2>Kiểm tra đầu vào</h2><ul>{issues.map((row, i) => <li key={i}><code>{row.path}</code>: {row.message}</li>)}</ul><p className="field-hint">Validate trên máy chủ kiểm tra thêm topology, policy và xung đột giữa các module.</p></section>}
    {candidate ? <NetworkServicesEditor candidate={candidate} capabilities={caps} disabled={!!busy || conflict} onChange={next => { setDraft({ ...draft, value: structuredClone(next.network_services) }); setError(""); setIssues([]); }}/> : <section className="panel">Chưa đọc được Candidate.</section>}
    <section className="panel m5-editor-actions"><span className="field-hint">{dirty ? "Bản nháp M5 chưa lưu" : "Editor đồng bộ Candidate"}</span>
      <button type="button" className="button button-ghost" disabled={!config || !!busy || !dirty} onClick={() => { setDraft(newDraft(config)); setIssues([]); setError(""); }}>Bỏ thay đổi và nạp lại Candidate</button>
      <button type="button" className="button button-primary" disabled={!editable || !dirty || conflict || !!busy} onClick={() => void save()}>{busy === "save" ? "Đang lưu…" : "Lưu M5 vào Candidate"}</button>
    </section>
  </div>;
}
