import { useState, useRef } from "react";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import {
  DialogContent,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { FirewallRule, Snapshot, presets } from "@/lib/firewall-policy";
import {
  all,
  decode,
  encode,
  addresses,
  cidr,
  Address,
  Port,
} from "./selectors";
import "./editor.css";

const catalog: Record<string, string> = {
  ...presets,
  BGP: "tcp:179",
  "DNS over TLS": "tcp:853",
  IMAPS: "tcp:993",
};
function Endpoint({
  title,
  value,
  change,
  proto,
  last = false,
}: {
  title: string;
  value: string;
  change: (s: string) => void;
  proto: string;
  last?: boolean;
}) {
  const list = Object.entries(catalog)
    .filter(
      ([name, v]) =>
        !name.includes(",") &&
        !v.includes("-") &&
        (proto === "both"
          ? v.includes(",")
          : v.split(",").some((s) => s.startsWith(proto + ":"))),
    )
    .map(([name, v]) => [name, v.split(",")[0].split(":")[1]])
    .sort(([a], [b]) => a.localeCompare(b));
  const [manual, setManual] = useState(false);
  const custom =
    (manual && value !== "any" && (!last || value !== "")) ||
    (!list.some(([, p]) => p === value) &&
      value !== "any" &&
      (!last || value !== ""));
  const digits = useRef({ time: 0, text: "" });
  return (
    <div className="re-pair">
      <label>
        {last ? "To" : "From"}
        <select
          aria-label={title}
          value={custom ? "other" : value}
          onKeyDown={(e) => {
            if (!/^\d$/.test(e.key)) return;
            e.preventDefault();
            const d = digits.current;
            d.text = (Date.now() - d.time < 900 ? d.text : "") + e.key;
            d.time = Date.now();
            const hit =
              list.find(([, p]) => p === d.text) ||
              list.find(([, p]) => p.startsWith(d.text));
            if (hit) {
              setManual(false);
              change(hit[1]);
            }
          }}
          onChange={(e) => {
            const v = e.target.value;
            setManual(v === "other");
            change(v === "other" ? (last ? "?" : "") : v);
          }}
        >
          {last ? (
            <option value="">Single port</option>
          ) : (
            <option value="any">Any</option>
          )}
          <option value="other">(other)</option>
          {list.map(([name, p]) => (
            <option key={name} value={p}>
              {name} ({p})
            </option>
          ))}
        </select>
      </label>
      <label>
        Custom
        <input
          aria-label={title + " custom"}
          disabled={!custom}
          inputMode="numeric"
          required
          pattern="[0-9]+"
          value={custom && value !== "?" ? value : ""}
          onChange={(e) => change(e.target.value || (last ? "?" : ""))}
        />
      </label>
    </div>
  );
}

function Side({
  name,
  networks,
  zones,
  zoneNames,
  selected,
  items,
  setZones,
  setItems,
}: {
  name: string;
  networks: Record<string, string[]>;
  zones: string[];
  zoneNames?:Record<string,string>;
  selected: string;
  items: Address[];
  setZones: (s: string) => void;
  setItems: (a: Address[]) => void;
}) {
  const chosen = selected === "any" || !selected ? [] : selected.split(",");
  return (
    <>
      <div className="re-line">
        <strong>{name} Zone</strong>
        <div className="re-wrap re-zones">
          {chosen.map((z) => (
            <button
              type="button"
              key={z}
              onClick={() => setZones(chosen.filter((x) => x !== z).join(","))}
            >
              {zoneNames?.[z]??z} ×
            </button>
          ))}
          <select
            aria-label={name + " Zone"}
            value={selected === "any" ? "any" : ""}
            onChange={(e) =>
              setZones(
                e.target.value === "any"
                  ? "any"
                  : [...chosen, e.target.value].join(","),
              )
            }
          >
            <option value="" disabled>
              {chosen.length ? "Add zone" : "Select zone"}
            </option>
            <option value="any">All zones</option>
            {zones.map((z) => (
              <option key={z} value={z} disabled={chosen.includes(z)}>
                {zoneNames?.[z]??z}
              </option>
            ))}
          </select>
        </div>
      </div>
      <div className="re-line">
        <strong>{name}</strong>
        <div className="re-address">
          <label title="Address inversion requires Engine support">
            <input type="checkbox" disabled /> Invert match
          </label>
          {items.map((a, i) => {
            const patch = (v: Partial<Address>) =>
              setItems(items.map((x, j) => (i === j ? { ...x, ...v } : x)));
            const id = name + " " + (i + 1);
            let invalid = "";
            if (a.ip)
              try {
                cidr(a);
              } catch (e) {
                invalid = (e as Error).message;
              }
            return (
              <div className="re-wrap" key={i}>
                <select
                  aria-label={id + " type"}
                  value={a.kind}
                  onChange={(e) =>
                    patch({ kind: e.target.value, ip: "", bits: "" })
                  }
                >
                  <option disabled={items.length > 1}>Any</option>
                  <option>Single host</option>
                  <option>Network</option>
                  {zones.map((z) => (
                    <option
                      key={z}
                      value={"net:" + z}
                      disabled={items.length > 1 || !networks[z]?.length}
                    >
                      {z} net
                      {items.length > 1
                        ? " - single selector only"
                        : !networks[z]?.length
                          ? " - no subnet available"
                          : ""}
                    </option>
                  ))}
                </select>
                <input
                  aria-invalid={!!invalid}
                  aria-label={id + " address"}
                  placeholder={name + " Address"}
                  disabled={a.kind === "Any" || a.kind.startsWith("net:")}
                  required
                  value={
                    a.kind.startsWith("net:")
                      ? networks[a.kind.slice(4)]?.join(", ") || ""
                      : a.ip
                  }
                  onChange={(e) => {
                    const raw = e.target.value.trim();
                    const parts = raw.split("/");
                    if (
                      parts.length === 2 &&
                      parts[1] &&
                      (a.kind === "Network" || parts[1] === "32")
                    )
                      patch({ ip: parts[0], bits: parts[1] });
                    else patch({ ip: raw });
                  }}
                />
                {a.kind === "Network" && (
                  <>
                    /
                    <input
                      aria-label={id + " prefix"}
                      style={{ maxWidth: 65 }}
                      required
                      value={a.bits}
                      onChange={(e) => patch({ bits: e.target.value })}
                    />
                  </>
                )}
                {items.length > 1 && (
                  <button
                    type="button"
                    aria-label={"Remove " + id}
                    onClick={() => setItems(items.filter((_, j) => i !== j))}
                  >
                    ×
                  </button>
                )}
                {invalid && <small className="text-fw-danger">{invalid}</small>}
              </div>
            );
          })}
          {items[0].kind !== "Any" && !items[0].kind.startsWith("net:") && (
            <button
              type="button"
              onClick={() =>
                setItems([...items, { kind: "Single host", ip: "", bits: "" }])
              }
            >
              + Add address
            </button>
          )}
        </div>
      </div>
    </>
  );
}

type Props = {
  initial: FirewallRule;
  snapshot: Snapshot;
  needsReload?: boolean;
  busy: boolean;
  error: string;
  close: () => void;
  reload: () => void;
  dirty: () => void;
  save: (rule: FirewallRule) => void;
};
export function RuleEditor({
  initial,
  snapshot,
  busy,
  needsReload,
  error,
  close,
  reload,
  dirty,
  save,
}: Props) {
  const [r, set] = useState(initial);
  const networks = snapshot.networks ?? {};
  function side(net: string, value: string) {
    return net ? [{ kind: "net:" + net, ip: "", bits: "" }] : addresses(value);
  }
  function resolve(items: Address[], id: string) {
    if (!id) return items.map(cidr).join(",");
    if (!networks[id]?.length || !snapshot.zones.includes(id))
      throw Error("Missing zone network: " + id);
    return networks[id].join(",");
  }
  const [src, setSrc] = useState(() => side(initial.sourceNet, initial.source));
  const [dst, setDst] = useState(() =>
    side(initial.destinationNet, initial.destination),
  );
  const [mode, setMode] = useState(() =>
    initial.id ? decode(initial.service).mode : "tcp",
  );
  const [rows, setRows] = useState(() => decode(initial.service).rows);
  const [advanced, expand] = useState(!!initial.sourcePort);
  const [sport, setSport] = useState(() => {
    const [from, to = ""] = (initial.sourcePort || "any").split("-");
    return { from, to };
  });
  const sourceLabel =
    sport.from === "any"
      ? "Any"
      : sport.from + (sport.to ? "-" + sport.to : "");

  const policy = snapshot.policies.find((p) => p.id === r.id);
  const ports = !["any", "icmp", "legacy"].includes(mode);
  const patch = (v: Partial<FirewallRule>) => {
    dirty();
    set({ ...r, ...v });
  };
  let issue = "",
    summary = "";
  const result = { ...r };
  try {
    if (!["allow", "deny", "reject"].includes(r.action))
      throw Error("Unsupported action: " + r.action);
    if (mode === "legacy") throw Error("Read only · " + initial.service);
    if (!r.sourceZones || !r.destinationZones)
      throw Error("Select source and destination zones.");
    result.sourceNet = src[0].kind.startsWith("net:")
      ? src[0].kind.slice(4)
      : "";
    result.destinationNet = dst[0].kind.startsWith("net:")
      ? dst[0].kind.slice(4)
      : "";
    if((result.sourceNet||result.destinationNet)&&!snapshot.sourcePorts)throw Error("Zone network preview only - update NGFW Engine and API to save.")
    result.source = resolve(src, result.sourceNet);
    result.sourcePort = "";
    if (ports && sport.from !== "any") {
      if (!snapshot.sourcePorts) throw Error("Source port unavailable");
      try {
        result.sourcePort = encode("tcp", [{ ...sport, proto: "tcp" }]).slice(
          4,
        );
      } catch {
        throw Error("Source port: enter 1-65535 in ascending order.");
      }
    }
    result.destination = resolve(dst, result.destinationNet);
    result.service = encode(mode, rows);
    if (initial.id) {
      // Keep exact candidate values when only unrelated fields changed.
      for (const key of ["source", "destination"] as const) {
        if (result[key] === addresses(initial[key]).map(cidr).join(","))
          result[key] = initial[key];
      }
      const original = decode(initial.service);
      if (
        mode === original.mode &&
        result.service === encode(mode, original.rows)
      )
        result.service = initial.service;
    }
    if(r.mode==="WAF" && result.service!=="any" && result.service.split(",").some(v=>!["tcp:80","tcp:443"].includes(v)))
      throw Error("WAF requires HTTP (TCP 80), HTTPS (TCP 443), or both.");
    summary = [
      r.action.toUpperCase(),
      r.status,
      r.sourceZones +
        " " +
        result.source +
        (result.sourcePort ? " port " + result.sourcePort : "") +
        " → " +
        r.destinationZones +
        " " +
        result.destination,
      result.service,
      r.mode??"None",
    ].join(" · ");
  } catch (e) {
    issue = (e as Error).message;
  }
  function update(i: number, v: Partial<Port>) {
    dirty();
    setRows(rows.map((x, j) => (i === j ? { ...x, ...v } : x)));
  }
  return (
    <DialogContent className="rule-editor" aria-describedby={undefined}>
      <DialogHeader>
        <DialogTitle>
          {r.id ? "Edit" : "Add"} Firewall Rule <small>Running</small>
        </DialogTitle>
      </DialogHeader>
      <form
        id="rule-fields"
        onSubmit={(e) => {
          e.preventDefault();
          if (issue || busy || needsReload || !r.name.trim()) return;
          if (
            initial.id &&
            [
              "source",
              "destination",
              "sourcePort",
              "sourceNet",
              "destinationNet",
              "sourceZones",
              "destinationZones",
              "service",
              "mode",
              "action",
              "status",
            ].some(
              (k) =>
                initial[k as keyof FirewallRule] !==
                result[k as keyof FirewallRule],
            ) &&
            !confirm(
              "Review changes to Running\n" +
                [
                  initial.action,initial.mode,
                  initial.status,
                  initial.sourceZones,
                  initial.sourcePort || "Any source port",
                  initial.source,
                  "→",
                  initial.destinationZones,
                  initial.destination,
                  initial.service,
                ].join(" ") +
                "\n" +
                summary,
            )
          )
            return;
          save(result);
        }}
      >
        <fieldset disabled={busy || mode === "legacy"}>
          <h3>General</h3>
          <div className="re-grid">
            <label>
              Rule Name
              <input
                required
                value={r.name}
                onChange={(e) => patch({ name: e.target.value })}
              />
            </label>
            <label>
              Action
              <select
                value={r.action}
                onChange={(e) => patch({ action: e.target.value, mode:e.target.value==="allow"?r.mode:"None" })}
              >
                <option value="allow">Allow</option>
                <option value="deny">Deny</option>
                <option value="reject">Reject</option>
              </select>
            </label>
            <label>
              Status
              <span className="re-wrap">
                <Switch
                  checked={r.status === "enabled"}
                  onCheckedChange={(v) =>
                    patch({ status: v ? "enabled" : "disabled" })
                  }
                />
                <span className="sr-only">{r.status}</span>
              </span>
            </label>
            <label>
              Schedule
              <input value="Always" readOnly />
            </label>
            <label>
              Address Family
              <input value="IPv4" readOnly />
            </label>
            <label>
              Protocol
              <select
                value={mode}
                onChange={(e) => {
                  const next = e.target.value;
                  if (
                    ports &&
                    next !== "mixed" &&
                    !confirm(
                      "Replace (source port " +
                        sourceLabel +
                        ") " +
                        rows
                          .map(
                            (x) =>
                              x.proto.toUpperCase() +
                              " " +
                              x.from +
                              (x.to ? "-" + x.to : ""),
                          )
                          .join(", ") +
                        " with " +
                        next.toUpperCase() +
                        " (all ports where applicable)?",
                    )
                  )
                    return;
                  dirty();
                  if (next === "any" || next === "icmp")
                    setSport({ from: "any", to: "" });
                  setMode(next);
                  if (next !== "mixed" || !ports)
                    setRows([all(next === "udp" ? "udp" : "tcp")]);
                  else if (mode === "both")
                    setRows(
                      rows.flatMap((row) => [
                        { ...row, proto: "tcp" },
                        { ...row, proto: "udp" },
                      ]),
                    );
                }}
              >
                {Object.entries({
                  any: "Any",
                  tcp: "TCP",
                  udp: "UDP",
                  both: "TCP/UDP",
                  icmp: "ICMP",
                  mixed: "Mixed",
                  ...(mode === "legacy" ? { legacy: initial.service } : {}),
                }).map(([k, v]) => (
                  <option key={k} value={k}>
                    {v}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <h3>Source</h3>
          <Side
            name="Source"
            networks={networks}
            zones={snapshot.zones} zoneNames={snapshot.zoneNames}
            selected={r.sourceZones}
            setZones={(sourceZones) => patch({ sourceZones })}
            items={src}
            setItems={(v) => {
              dirty();
              setSrc(v);
            }}
          />
          {ports && (
            <>
              <div className="re-advanced">
                <button
                  type="button"
                  aria-expanded={advanced}
                  onClick={() => expand(!advanced)}
                >
                  {advanced ? "− Hide" : "+ Display"} Advanced
                </button>
                <span>Source port: {sourceLabel}</span>
              </div>
              {advanced && (
                <div className="re-line">
                  <strong>Source Port Range</strong>
                  <div className="re-service">
                    <Endpoint
                      key={mode}
                      title="Source From"
                      proto={mode === "mixed" ? "both" : mode}
                      value={sport.from}
                      change={(from) => {
                        dirty();
                        setSport({ from, to: from === "any" ? "" : sport.to });
                      }}
                    />
                    <fieldset disabled={sport.from === "any"}>
                      <Endpoint
                        key={mode}
                        title="Source To"
                        proto={mode === "mixed" ? "both" : mode}
                        last
                        value={sport.to}
                        change={(to) => {
                          dirty();
                          setSport({ ...sport, to });
                        }}
                      />
                    </fieldset>
                    {!snapshot.sourcePorts && (
                      <small>
                        Preview only - Update Engine and API to save source
                        ports.
                      </small>
                    )}
                  </div>
                </div>
              )}
            </>
          )}
          <h3>Destination</h3>
          <Side
            name="Destination"
            networks={networks}
            zones={snapshot.zones} zoneNames={snapshot.zoneNames}
            selected={r.destinationZones}
            setZones={(destinationZones) => patch({ destinationZones })}
            items={dst}
            setItems={(v) => {
              dirty();
              setDst(v);
            }}
          />
          {ports && (
            <div className="re-line re-ports">
              <strong>Destination Port Range</strong>
              <div>
                {rows.map((row, i) => {
                  const proto = mode === "mixed" ? row.proto : mode;
                  const label = "Destination " + (i + 1);
                  return (
                    <div
                      className="re-service"
                      key={mode + "-" + i + "-" + proto}
                    >
                      {mode === "mixed" && (
                        <select
                          aria-label={label + " protocol"}
                          value={proto}
                          onChange={(e) => {
                            if (
                              confirm(
                                "Reset " +
                                  proto +
                                  " " +
                                  row.from +
                                  " " +
                                  row.to +
                                  "?",
                              )
                            )
                              update(i, all(e.target.value));
                          }}
                        >
                          <option value="tcp">TCP</option>
                          <option value="udp">UDP</option>
                        </select>
                      )}
                      <Endpoint
                        title={label + " From"}
                        proto={proto}
                        value={row.from}
                        change={(from) =>
                          update(i, { from, to: from === "any" ? "" : row.to })
                        }
                      />
                      <fieldset disabled={row.from === "any"}>
                        <Endpoint
                          title={label + " To"}
                          proto={proto}
                          last
                          value={row.to}
                          change={(to) => update(i, { to })}
                        />
                      </fieldset>
                      {rows.length > 1 && (
                        <button
                          aria-label={"Remove " + label}
                          type="button"
                          onClick={() => {
                            dirty();
                            setRows(rows.filter((_, j) => i !== j));
                          }}
                        >
                          ×
                        </button>
                      )}
                      {Number(row.to) > Number(row.from) && (
                        <strong className="re-warning">
                          {Number(row.to) - Number(row.from) + 1} ports
                        </strong>
                      )}
                    </div>
                  );
                })}
                <button
                  type="button"
                  onClick={() => {
                    dirty();
                    setRows([...rows, { proto: "tcp", from: "", to: "" }]);
                  }}
                >
                  + Add service
                </button>
              </div>
            </div>
          )}
          <div className="re-profile">
            <strong><label htmlFor="rule-mode">Mode</label></strong>
            <select id="rule-mode" style={{maxWidth:200}} value={r.mode??"None"}
              disabled={r.action!=="allow"} onChange={e=>patch({mode:e.target.value})}>
              <option>None</option>
              {["IDS","IPS","WAF"].map(value=>
                <option key={value} disabled={!snapshot.availableModes?.includes(value)}>{value}</option>)}
              {initial.mode==="Custom"&&<option>Custom</option>}
            </select>
            <span>{policy?.applications?.length ? "Applications: "+policy.applications.join(", ") : ""}</span>
          </div>
        </fieldset>
      </form>
      <footer>
        <div aria-live="polite">
          {summary}
          {summary.includes("/0") && " · All IPv4 addresses"}
          {(issue || error) && (
            <div className="text-fw-danger" role="alert">
              {issue || error}
            </div>
          )}
        </div>
        {error && (
          <Button variant="outline" disabled={busy} onClick={reload}>
            Reload
          </Button>
        )}
        <Button variant="outline" disabled={busy} onClick={close}>
          Cancel
        </Button>
        <Button form="rule-fields" disabled={busy || needsReload || !!issue || !r.name.trim()}>
          {r.id ? "Update" : "Add"} Rule
        </Button>
      </footer>
    </DialogContent>
  );
}
