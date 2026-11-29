import { useState } from "react";
import type { NGFWConfig } from "../types";
import { inspectNetworkShape, mutationSupported, replaceNetworkServices } from "./model";
import { fieldDefault, networkSchema, referenceOptions, type Field } from "./schema";
import { networkFeatures, type NetworkSection, type NetworkServicesCapabilities, type NetworkServicesConfig } from "./types";

type FieldProps = { field: Field; value: unknown; path: string; candidate: NGFWConfig; onChange: (value: unknown) => void };
const objectValue = (v: unknown): Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v) ? v as Record<string, unknown> : {};
const wanSchema = networkSchema.fields!.wan;
const wanFailoverSchema = {
  ...wanSchema, fields: { ...wanSchema.fields, mode: { ...wanSchema.fields!.mode, values: ["", "FRR_FAILOVER"] } },
};

function CandidateField({ field: f, value, path, candidate, onChange }: FieldProps) {
  if (f.kind === "object") {
    if (value == null && f.optional) return <div className="m5-object"><button type="button" className="button button-secondary" onClick={() => onChange(fieldDefault(f))}>Cấu hình {f.label}</button></div>;
    const row = objectValue(value);
    return <fieldset className="m5-object"><legend>{f.label}</legend>
      {f.optional && <button type="button" className="button button-ghost m5-remove" onClick={() => onChange(undefined)}>Xóa cấu hình {f.label}</button>}
      <div className="m5-fields">{Object.entries(f.fields!).map(([key, child]) => <CandidateField key={key} field={child} value={row[key]} path={`${path}.${key}`} candidate={candidate} onChange={next => {
        const changed = { ...row }; if (next === undefined) delete changed[key]; else changed[key] = next; onChange(changed);
      }}/>)}</div>
    </fieldset>;
  }
  if (f.kind === "array") {
    const rows = Array.isArray(value) ? value : [];
    const update = (index: number, next: unknown) => onChange(rows.map((row, i) => i === index ? next : row));
    return <section className="m5-collection" aria-label={path}><div className="panel-heading"><div><h3>{f.label}</h3><p>{rows.length}/{f.maxItems}</p></div>
      <button type="button" className="button button-secondary" disabled={rows.length >= f.maxItems!} onClick={() => onChange([...rows, fieldDefault(f.item!)])}>Thêm {f.label}</button></div>
      {rows.map((row, i) => <details key={i} className="m5-row" open={f.item!.kind !== "object" || undefined}>
        <summary>{f.item!.label} {i + 1}{typeof objectValue(row).id === "string" && objectValue(row).id ? ` · ${objectValue(row).id}` : ""}</summary>
        <div className="m5-row-body"><CandidateField field={f.item!} value={row} path={`${path}[${i}]`} candidate={candidate} onChange={next => update(i, next)}/>
          <button type="button" className="button button-ghost" aria-label={`Xóa ${path}[${i}]`} onClick={() => onChange(rows.filter((_, j) => j !== i))}>Xóa {f.item!.label}</button></div>
      </details>)}
    </section>;
  }
  const scalar = value ?? (f.kind === "boolean" ? false : "");
  let control;
  if (f.kind === "boolean" && !f.optional) {
    control = <input type="checkbox" name={path} checked={scalar === true} onChange={e => onChange(e.target.checked)}/>;
  } else if (f.kind === "boolean") {
    control = <select name={path} value={value == null ? "" : String(value)} onChange={e => onChange(e.target.value === "" ? undefined : e.target.value === "true")}><option value="">Mặc định (passive)</option><option value="true">true</option><option value="false">false</option></select>;
  } else if (f.values || f.ref) {
    const options = f.ref ? referenceOptions(f.ref, candidate) : f.values!.map(v => ({ value: v, label: v || "Mặc định" }));
    const current = String(scalar);
    control = <select name={path} value={current} onChange={e => onChange(e.target.value === "" && f.optional ? undefined : e.target.value)}>
      {!options.some(x => x.value === "") && <option value="">{f.optional ? "Không đặt" : "Chọn…"}</option>}
      {current && !options.some(x => x.value === current) && <option value={current}>{current} (không có trong Candidate)</option>}
      {options.map((row, i) => <option key={`${row.value}-${i}`} value={row.value}>{row.label}</option>)}
    </select>;
  } else {
    control = <input name={path} type={f.kind === "number" ? "number" : "text"} step={f.kind === "number" ? 1 : undefined} min={f.kind === "number" ? (f.zeroDefault ? 0 : f.min) : undefined} max={f.max} maxLength={f.kind === "text" ? 1024 : undefined} value={String(scalar)} autoComplete="off" spellCheck={false} onChange={e => {
      if (f.kind === "number") {
        if (e.target.value === "") onChange(f.optional ? undefined : 0);
        else { const n = Number(e.target.value); if (Number.isFinite(n)) onChange(n); }
      } else onChange(e.target.value);
    }}/>;
  }
  return <label className={f.kind === "boolean" && !f.optional ? "m5-check" : undefined}>{f.label}{control}{f.hint && <small>{f.hint}</small>}{f.optional && f.kind === "number" && <small>Để trống: không đặt; 0 được giữ nguyên.</small>}</label>;
}

export type NetworkServicesEditorProps = {
  candidate: NGFWConfig; capabilities: NetworkServicesCapabilities | null;
  disabled?: boolean; onChange: (candidate: NGFWConfig) => void;
};

export function NetworkServicesEditor({ candidate, capabilities, disabled, onChange }: NetworkServicesEditorProps) {
  const [section, setSection] = useState<NetworkSection>("routing");
  const n = candidate.network_services;
  const shape = inspectNetworkShape(n);
  const compatible = shape.valid && !shape.unknown.length && (n == null || n.schema === 1);
  const locked = disabled || !compatible || !mutationSupported(capabilities, n);
  const field = section === "wan" && capabilities?.limits?.wan_failover_only === 1 ? wanFailoverSchema : networkSchema.fields![section];
  const change = (next: NetworkServicesConfig | null | undefined) => { if (!locked && mutationSupported(capabilities, next)) onChange(replaceNetworkServices(candidate, next)); };
  return <section className="panel m5-editor">
    <div className="panel-heading"><div><h2>Candidate M5</h2><p>Routing · WAN · HAProxy · HA/VRRP</p></div></div>
    {!compatible && <p className="inline-error" role="alert">Editor chưa hỗ trợ cấu trúc tại {shape.unknown[0] ?? "network_services"}. Cấu hình được giữ nguyên; dùng JSON nâng cao để kiểm tra.</p>}
    <fieldset disabled={locked} className="m5-form">
      {n == null ? <div><p className="muted">M5 chưa được cấu hình trong Candidate.</p><button type="button" className="button button-secondary" onClick={() => change({ schema: 1, enabled: false })}>Thêm cấu hình M5</button></div> : compatible &&
        <div className="panel-heading"><label className="m5-check">Bật M5<input type="checkbox" name="network_services.enabled" checked={n.enabled === true} onChange={e => change({ ...n, enabled: e.target.checked })}/></label>
          <button type="button" className="button button-ghost" onClick={() => change(undefined)}>Xóa M5 khỏi Candidate</button></div>}
    </fieldset>
    {n != null && compatible && <>
        <div className="subnav" role="tablist" aria-label="Cấu hình M5">{(Object.keys(networkFeatures) as NetworkSection[]).map(key => <button type="button" key={key} role="tab" aria-selected={section === key} className={section === key ? "active" : ""} onClick={() => setSection(key)}>{networkSchema.fields![key].label}</button>)}</div>
        {section === "load_balancer" && <p className="field-hint">DELIVERY_ONLY: HAProxy phân phối kết nối; không thay quyết định firewall. M4 và HAProxy không cùng được bật trong cấu hình hiệu lực.</p>}
        {section === "ha" && <p className="field-hint">VRRP chuyển VIP cho kết nối mới; không đồng bộ session/conntrack giữa hai firewall.</p>}
        {section === "wan" && <p className="field-hint">Dùng hai interface trở lên, với một BGP peer có BFD trên mỗi interface. TCP probe hiển thị sức khỏe dịch vụ. FRR chọn tuyến theo BGP/BFD.</p>}
        {!capabilities?.supported?.includes(networkFeatures[section]) && <p className="field-hint">Engine chưa hỗ trợ cấu hình phần này.</p>}
        <fieldset disabled={locked || !capabilities?.supported?.includes(networkFeatures[section])} className="m5-form">
        <div role="tabpanel" aria-label={field.label}><CandidateField key={section} field={field} value={n[section]} path={`network_services.${section}`} candidate={candidate} onChange={value => {
          const next = { ...n }; if (value === undefined) delete next[section]; else next[section] = value as never; change(next);
        }}/></div>
        </fieldset>
    </>}
  </section>;
}
