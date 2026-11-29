import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { errorMessage } from "../api";
import type { InterfaceConfig, NGFWConfig } from "../types";
import { candidateFingerprint, interfaceDeleteBlockers, interfaceDraft, NEW_ZONE, saveInterfaceDraft, validateInterfaceDraft, type DraftIssues, type InterfaceDraft } from "./vlanModel";

type EditTarget = { kind: "vlan" | "trunk"; value?: InterfaceConfig; fingerprint: string };
type Props = {
  candidate: NGFWConfig;
  disabled: boolean;
  onSave: (candidate: NGFWConfig, reportError?: (error: unknown) => void) => Promise<boolean>;
  onEditing: (editing: boolean) => void;
};

function Field({ name, title, errors, children }: { name: keyof InterfaceDraft; title: string; errors: DraftIssues; children: ReactNode }) {
  return <label>{title}{children}{errors[name] && <small className="field-error" role="alert" id={`vlan-error-${name}`}>{errors[name]}</small>}</label>;
}

export function VlanPanel({ candidate, disabled, onSave, onEditing }: Props) {
  const [target, setTarget] = useState<EditTarget | null>(null);
  const [deleting, setDeleting] = useState<InterfaceConfig | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const inFlight = useRef(false);
  const current = useRef(candidate);
  current.current = candidate;
  const deleteFingerprint = useRef("");
  const vlans = candidate.interfaces.filter(item => item.mode === "VLAN_SUBINTERFACE");
  const trunks = candidate.interfaces.filter(item => item.mode === "VLAN_PARENT");
  useEffect(() => { onEditing(Boolean(target || deleting || busy)); }, [target, deleting, busy, onEditing]);

  function open(kind: EditTarget["kind"], value?: InterfaceConfig) {
    if (disabled || inFlight.current) return;
    setError("");
    setTarget({ kind, value, fingerprint: candidateFingerprint(current.current) });
  }
  function confirmDelete(value: InterfaceConfig) {
    if (disabled || inFlight.current) return;
    setError("");
    deleteFingerprint.current = candidateFingerprint(current.current);
    setDeleting(value);
  }
  async function persist(next: NGFWConfig, fingerprint: string): Promise<boolean> {
    if (disabled || inFlight.current) return false;
    if (candidateFingerprint(current.current) !== fingerprint) {
      setError("Candidate vừa thay đổi. Hủy và mở lại form để dùng cấu hình mới nhất.");
      return false;
    }
    inFlight.current = true;
    setBusy(true);
    setError("");
    let failure = "";
    try {
      const ok = await onSave(next, reason => { failure = errorMessage(reason); });
      if (!ok) setError(failure || "Chưa lưu được Candidate. Kiểm tra quyền ADMIN và thông báo lỗi từ API.");
      return ok;
    } catch (reason) {
      setError(errorMessage(reason));
      return false;
    } finally {
      inFlight.current = false;
      setBusy(false);
    }
  }
  async function save(draft: InterfaceDraft): Promise<void> {
    if (!target || Object.keys(validateInterfaceDraft(current.current, draft, target.kind, target.value)).length) return;
    if (await persist(saveInterfaceDraft(current.current, draft, target.kind, target.value), target.fingerprint)) setTarget(null);
  }
  async function remove(): Promise<void> {
    if (!deleting || interfaceDeleteBlockers(current.current, deleting).length) return;
    const next = structuredClone(current.current);
    next.interfaces = next.interfaces.filter(item => item.id !== deleting.id);
    if (await persist(next, deleteFingerprint.current)) setDeleting(null);
  }
  const rowActions = (value: InterfaceConfig, kind: EditTarget["kind"]) => <div className="row-actions">
    <button type="button" className="text-button" disabled={disabled || busy} aria-label={`Sửa ${value.name}`} onClick={() => open(kind, value)}>Sửa</button>
    <button type="button" className="text-button vlan-delete" disabled={disabled || busy} aria-label={`Xóa ${value.name}`} onClick={() => confirmDelete(value)}>Xóa</button>
  </div>;

  return <>
    <section className="panel table-panel" aria-label="Quản lý VLAN">
      <div className="panel-heading padded"><div><h2>VLAN</h2><p>{vlans.length} VLAN trong Candidate · Lưu → Validate → Commit để áp dụng</p></div><div className="panel-heading-actions">
        <button type="button" className="button button-ghost" disabled={disabled || busy} onClick={() => open("trunk")}>Thêm cổng trunk</button>
        <button type="button" className="button button-primary" disabled={disabled || busy || !trunks.length} title={!trunks.length ? "Thêm cổng trunk trước khi tạo VLAN" : "Tạo VLAN trên một cổng trunk"} onClick={() => open("vlan")}>Thêm VLAN</button>
      </div></div>
      {disabled && <p className="vlan-notice">Đăng nhập bằng tài khoản ADMIN để thay đổi VLAN.</p>}
      {!trunks.length && <p className="vlan-notice">Chưa có cổng trunk. Bấm “Thêm cổng trunk” để khai báo một cổng Linux chưa dùng; mỗi VLAN sẽ dùng chung cổng trunk đó.</p>}
      <div className="table-scroll"><table><thead><tr><th>VLAN / Interface</th><th>Cổng trunk</th><th>Zone</th><th>Địa chỉ IP</th><th>MTU</th><th>Admin</th><th>Thao tác</th></tr></thead><tbody>
        {vlans.map(value => { const parent = trunks.find(item => item.id === value.parent_interface_id); return <tr key={value.id}>
          <td><strong>{value.name}</strong><small className="mono">{value.system_name} · VLAN {value.vlan_id}</small></td><td><strong>{parent?.system_name ?? value.parent_interface_id}</strong><small>{parent?.name ?? "Không tìm thấy trunk"}</small></td>
          <td><span className="badge badge-blue">{value.zone_id || "—"}</span></td><td>{[...value.ipv4_addresses, ...(value.ipv6_addresses ?? [])].map(address => <small className="mono" key={address}>{address}</small>)}{!value.ipv4_addresses.length && !value.ipv6_addresses?.length && <span className="muted">Chưa gán IP</span>}</td>
          <td>{value.mtu || "Mặc định"}</td><td><span className={`badge badge-${value.admin_state ? "low" : "neutral"}`}>{value.admin_state ? "Bật" : "Tắt"}</span></td><td>{rowActions(value, "vlan")}</td>
        </tr>; })}
        {!vlans.length && <tr><td colSpan={7}><div className="empty-state"><strong>Chưa có VLAN</strong><p>Tạo interface 802.1Q trên cổng trunk và gán vào zone để quản lý bằng policy.</p></div></td></tr>}
      </tbody></table></div>
      {trunks.length > 0 && <div className="vlan-trunks"><h3>Cổng trunk</h3>{trunks.map(value => <div key={value.id} className="vlan-trunk-row"><div><strong>{value.name}</strong><small>{value.system_name} · MTU {value.mtu || "mặc định"} · {vlans.filter(item => item.parent_interface_id === value.id).length} VLAN · Admin {value.admin_state ? "bật" : "tắt"}</small></div>{rowActions(value, "trunk")}</div>)}</div>}
    </section>
    {target && <VlanEditor key={`${target.kind}:${target.value?.id ?? "new"}`} candidate={candidate} target={target} busy={busy} disabled={disabled} error={error} onClose={() => { if (!inFlight.current) { setTarget(null); setError(""); } }} onSave={save}/>}
    {deleting && <DeleteDialog value={deleting} blockers={interfaceDeleteBlockers(candidate, deleting)} busy={busy} error={error} disabled={disabled} onClose={() => { if (!inFlight.current) { setDeleting(null); setError(""); } }} onDelete={remove}/>}
  </>;
}

function useDialog(close: () => void, busy: boolean) {
  const ref = useRef<HTMLFormElement>(null);
  const closeRef = useRef(close);
  closeRef.current = close;
  useEffect(() => {
    if (typeof document === "undefined") return;
    const previous = document.activeElement as HTMLElement | null;
    const overflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const dialog = ref.current;
    dialog?.querySelector<HTMLElement>("input:not(:disabled),select:not(:disabled),button:not(:disabled)")?.focus();
    const keydown = (event: KeyboardEvent) => {
      if (event.key === "Escape") { event.preventDefault(); if (!busy) closeRef.current(); }
      if (event.key !== "Tab" || !dialog) return;
      const fields = Array.from(dialog.querySelectorAll<HTMLElement>("input:not(:disabled),select:not(:disabled),textarea:not(:disabled),button:not(:disabled),[tabindex='0']"));
      if (!fields.length) return;
      const first = fields[0], last = fields[fields.length - 1];
      if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
      else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
    };
    document.addEventListener("keydown", keydown);
    return () => { document.removeEventListener("keydown", keydown); document.body.style.overflow = overflow; previous?.focus(); };
  }, [busy]);
  return ref;
}

function VlanEditor({ candidate, target, busy, disabled, error, onClose, onSave }: { candidate: NGFWConfig; target: EditTarget; busy: boolean; disabled: boolean; error: string; onClose: () => void; onSave: (draft: InterfaceDraft) => Promise<void> }) {
  const [draft, setDraft] = useState(() => interfaceDraft(candidate, target.value));
  const [errors, setErrors] = useState<DraftIssues>({});
  const manual = useRef(new Set<string>(target.value ? ["id", "name", "system_name"] : []));
  const ref = useDialog(onClose, busy);
  const vlan = target.kind === "vlan";
  const title = `${target.value ? "Sửa" : "Thêm"} ${vlan ? "VLAN" : "cổng trunk"}`;
  function change<K extends keyof InterfaceDraft>(key: K, value: InterfaceDraft[K]) {
    manual.current.add(key);
    setDraft(current => {
      const next = { ...current, [key]: value };
      if (vlan && (key === "vlan_id" || key === "parent_interface_id")) {
        const parent = candidate.interfaces.find(item => item.id === next.parent_interface_id);
        if (!manual.current.has("id")) next.id = next.vlan_id ? `vlan-${next.vlan_id}` : "";
        if (!manual.current.has("name")) next.name = next.vlan_id ? `VLAN ${next.vlan_id}` : "";
        if (!manual.current.has("system_name")) next.system_name = parent && next.vlan_id ? `${parent.system_name}.${next.vlan_id}` : "";
        if (!manual.current.has("mtu") && parent) next.mtu = String(parent.mtu || 1500);
      }
      return next;
    });
    setErrors({});
  }
  function submit(event: FormEvent) {
    event.preventDefault();
    if (busy || disabled) return;
    const issues = validateInterfaceDraft(candidate, draft, target.kind, target.value);
    setErrors(issues);
    if (!Object.keys(issues).length) void onSave(draft);
  }
  const input = (name: keyof InterfaceDraft, extra: Record<string, unknown> = {}) => <input name={name} value={String(draft[name])} aria-invalid={Boolean(errors[name])} aria-describedby={errors[name] ? `vlan-error-${name}` : undefined} onChange={event => change(name, event.target.value)} {...extra}/>;
  return <div className="modal-layer vlan-dialog-layer">
    <div className="modal-scrim" onClick={() => { if (!busy) onClose(); }}/>
    <form ref={ref} className="modal vlan-modal" role="dialog" aria-modal="true" aria-labelledby="vlan-dialog-title" onSubmit={submit} noValidate>
      <div className="modal-header"><div><span className="eyebrow">CANDIDATE NETWORK</span><h2 id="vlan-dialog-title">{title}</h2></div></div>
      <div className="modal-body">
        <p className="vlan-intro">{vlan ? "VLAN tạo mạng logic 802.1Q trên cổng trunk. Lưu form chỉ cập nhật Candidate; Commit mới áp dụng lên Linux." : "Khai báo cổng Linux hiện có để mang traffic VLAN có gắn tag. Cổng trunk không có zone hoặc IP riêng; các VLAN con sẽ có zone và IP."}</p>
        {error && <div className="inline-error" role="alert">{error}</div>}
        <fieldset className="vlan-fields" disabled={busy || disabled}>
          {vlan && <div className="form-row two">
            <Field name="parent_interface_id" title="Cổng trunk" errors={errors}><select name="parent_interface_id" value={draft.parent_interface_id} aria-invalid={Boolean(errors.parent_interface_id)} onChange={event => change("parent_interface_id", event.target.value)}><option value="">Chọn cổng trunk</option>{candidate.interfaces.filter(item => item.mode === "VLAN_PARENT").map(item => <option key={item.id} value={item.id}>{item.name} ({item.system_name}){!item.admin_state ? " · đang tắt" : ""}</option>)}</select></Field>
            <Field name="vlan_id" title="VLAN ID" errors={errors}>{input("vlan_id", { type: "number", min: 1, max: 4094, placeholder: "20", required: true })}</Field>
          </div>}
          <div className="form-row two"><Field name="id" title="Interface ID" errors={errors}>{input("id", { disabled: Boolean(target.value), maxLength: 64, placeholder: vlan ? "vlan-20" : "trunk-lan", required: true })}<small>ID dùng để tham chiếu trong route và cấu hình.</small></Field><Field name="name" title="Tên hiển thị" errors={errors}>{input("name", { placeholder: vlan ? "VLAN 20" : "LAN trunk", required: true })}</Field></div>
          <div className="form-row two"><Field name="system_name" title="Tên cổng Linux" errors={errors}>{input("system_name", { maxLength: 15, placeholder: vlan ? "ens37.20" : "ens40", required: true })}<small>{vlan ? "Tự gợi ý theo cổng trunk và VLAN ID; tối đa 15 ký tự." : "Tên NIC có sẵn trong máy ảo, chưa được khai báo trong Candidate. Form không tạo thêm card VMware."}</small></Field><Field name="mtu" title="MTU" errors={errors}>{input("mtu", { type: "number", min: 0, max: 65535, required: true })}<small>0: dùng mặc định; MTU VLAN không vượt quá trunk.</small></Field></div>
          {vlan && <>
            <Field name="zone_id" title="Zone" errors={errors}><select name="zone_id" value={draft.zone_id} aria-invalid={Boolean(errors.zone_id)} onChange={event => change("zone_id", event.target.value)}><option value="">Chọn zone</option>{candidate.zones.map(zone => <option key={zone.id} value={zone.id}>{zone.name} ({zone.id})</option>)}<option value={NEW_ZONE}>Tạo zone mới…</option></select></Field>
            {draft.zone_id === NEW_ZONE && <div className="form-row two"><Field name="new_zone_id" title="Zone ID mới" errors={errors}>{input("new_zone_id", { maxLength: 64, placeholder: "users-vlan20", required: true })}</Field><Field name="new_zone_name" title="Tên zone mới" errors={errors}>{input("new_zone_name", { placeholder: "Users VLAN 20", required: true })}</Field></div>}
            <div className="form-row two"><Field name="ipv4" title="Địa chỉ IPv4 / prefix" errors={errors}><textarea name="ipv4" rows={3} value={draft.ipv4} placeholder="192.168.20.1/24" aria-invalid={Boolean(errors.ipv4)} onChange={event => change("ipv4", event.target.value)}/><small>Không bắt buộc. Mỗi địa chỉ một dòng.</small></Field><Field name="ipv6" title="Địa chỉ IPv6 / prefix" errors={errors}><textarea name="ipv6" rows={3} value={draft.ipv6} placeholder="fd20::1/64" aria-invalid={Boolean(errors.ipv6)} onChange={event => change("ipv6", event.target.value)}/><small>Không bắt buộc. Mỗi địa chỉ một dòng.</small></Field></div>
          </>}
          <Field name="admin_state" title="Trạng thái quản trị" errors={errors}><select name="admin_state" value={draft.admin_state ? "up" : "down"} aria-invalid={Boolean(errors.admin_state)} onChange={event => change("admin_state", event.target.value === "up")}><option value="up">Bật (UP)</option><option value="down">Tắt (DOWN)</option></select></Field>
          {vlan && <p className="field-hint">Tạo VLAN không tự mở quyền truy cập. Dùng policy để cho phép traffic giữa các zone; NIC/switch phía kết nối cần mang đúng VLAN tag.</p>}
        </fieldset>
      </div><div className="modal-footer"><button type="button" className="button button-ghost" disabled={busy} onClick={onClose}>Hủy</button><button type="submit" className="button button-primary" disabled={busy || disabled}>{busy && <span className="spinner"/>}Lưu vào Candidate</button></div>
    </form>
  </div>;
}

function DeleteDialog({ value, blockers, busy, disabled, error, onClose, onDelete }: { value: InterfaceConfig; blockers: string[]; busy: boolean; disabled: boolean; error: string; onClose: () => void; onDelete: () => Promise<void> }) {
  const ref = useDialog(onClose, busy);
  return <div className="modal-layer vlan-dialog-layer"><div className="modal-scrim" onClick={() => { if (!busy) onClose(); }}/><form ref={ref} className="modal" role="dialog" aria-modal="true" aria-labelledby="vlan-delete-title" onSubmit={event => { event.preventDefault(); if (!busy && !disabled && !blockers.length) void onDelete(); }}>
    <div className="modal-header"><h2 id="vlan-delete-title">Xóa {value.mode === "VLAN_PARENT" ? "cổng trunk" : "VLAN"}?</h2></div><div className="modal-body vlan-delete-body"><p><strong>{value.name}</strong> · <code>{value.system_name}</code></p>
      {error && <div className="inline-error" role="alert">{error}</div>}
      {blockers.length ? <div role="alert"><p>Gỡ các tham chiếu sau trước khi xóa:</p><ul>{blockers.map((message, index) => <li key={index}>{message}</li>)}</ul></div> : <p>Interface sẽ bị xóa khỏi Candidate. Commit mới áp dụng thay đổi lên Linux. Zone được giữ lại để bạn tiếp tục sử dụng.</p>}
    </div><div className="modal-footer"><button type="button" className="button button-ghost" disabled={busy} onClick={onClose}>Hủy</button><button type="submit" className="button button-danger" disabled={busy || disabled || Boolean(blockers.length)}>{busy && <span className="spinner"/>}Xóa khỏi Candidate</button></div>
  </form></div>;
}
