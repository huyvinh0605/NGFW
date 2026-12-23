"use client";
import {applyConfig, waitForApply} from "@/lib/config-write";

import { memo, useLayoutEffect, useState, useEffect, useMemo, useRef } from "react";
import { Card, CardContent } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { RuleEditor } from "./rule-editor";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Dialog, DialogTrigger } from "@/components/ui/dialog";
import {
  GripVertical,

  Plus,
  Edit,
  Trash2,
  Search,
  Download,
  Upload,
  Clock,

} from "lucide-react";

import { FirewallRule, Snapshot, presets } from "@/lib/firewall-policy";

const endpoint = "/api/sentinel/firewall-rules";
const blank: FirewallRule = {
  mode:"None",sourcePort:"",sourceNet:"",destinationNet:"",id:"", name:"", priority:1, source:"any", destination:"any", service:"any",
  sourceZones:"any", destinationZones:"any", status:"disabled", action:"deny",
  schedule:"Always", description:""
};

function RuleEndpoint({address,zones,zoneNames}:{address:string;zones:string;zoneNames?:Record<string,string>}) {
  return <td>
    {address.split(",").map((ip,i)=><div key={i} className="rule-ip">{ip==="any"?"Any":ip}</div>)}
    <div className="rule-tags">{zones.split(",").map(zone=>
      <span key={zone} className="zone-pill" data-zone={zone.toLowerCase()}>{zoneNames?.[zone]??zone}</span>
    )}</div>
  </td>
}

function serviceLabel(value:string){
  if(value==="any")return "Any";
  const name=Object.entries(presets).find(([key,ports])=>!key.includes(",")&&ports.split(",").includes(value))?.[0];
  return (name?name+" \u00b7 ":"")+value.toUpperCase().replace(":"," ").replace("-","\u2013");
}

export default function FirewallRules() {
  const [snapshot,setSnapshot] = useState<Snapshot|null>(null);
  const [busy,setBusy] = useState(true);
  const [error,setError] = useState("");
  const [notice,setNotice] = useState("");
  const [needsReload,setNeedsReload] = useState(false);
  const [pendingId,setPendingId] = useState<string>();
  const rules = snapshot?.rules;
  const [searchTerm, setSearchTerm] = useState("");
  const [actionFilter, setActionFilter] = useState<string>("all");
  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [isAddDialogOpen, setIsAddDialogOpen] = useState(false);
  const [newRule,setNewRule] = useState(blank);
  const dirty = useRef(false);
  function closeForm() {
    if(busy || (dirty.current && !confirm("Discard unsaved changes?")))return false;
    setIsAddDialogOpen(false);
    return true;
  }

  async function load(signal?:AbortSignal) {
    setBusy(true);
    setError("");
    try {
      await waitForApply();
      const deadline=AbortSignal.timeout(20000);
      const res=await fetch(endpoint,{cache:"no-store",signal:signal ? AbortSignal.any([signal,deadline]) : deadline});
      const body=await res.json();
      if(!res.ok) throw Error(body.error);
      if(!signal?.aborted) { setSnapshot(body); setNeedsReload(false); }
    } catch(e) {
      if(!signal?.aborted) {
        setSnapshot(null);
        setError(e instanceof Error?e.message:"Không đọc được Running.");
      }
    } finally { if(!signal?.aborted) setBusy(false); }
  }
  useEffect(()=>{
    const controller=new AbortController();
    void load(controller.signal);
    return ()=>controller.abort();
  },[]);
  const filteredRules = useMemo(()=>{
    const term=searchTerm.trim().toLowerCase();
    return (rules??[]).filter(r=>
      (actionFilter==="all"||r.action===actionFilter) &&
      (statusFilter==="all"||r.status===statusFilter) &&
      [r.name,r.id,r.source,r.destination,r.sourceZones,r.destinationZones,r.service,r.description,r.mode??""]
        .some(s=>s.toLowerCase().includes(term)));
  },[rules,searchTerm,actionFilter,statusFilter]);

  function openForm(rule?:FirewallRule) {
    dirty.current=false; setError(""); setNotice("");
    setNewRule(rule??{...blank,priority:Math.max(0,...(rules??[]).map(r=>r.priority))+1});
    setIsAddDialogOpen(true);
  }
  async function save(change:Record<string,unknown> & {id?:string}) {
    if(!snapshot||busy||needsReload) return;
    const toggle = change.op === "toggle";
    setPendingId(toggle ? change.id : undefined);
    setBusy(true);
    setError("");
    setNotice("");
    let received = false;
    const deadline = AbortSignal.timeout(120000);
    try {
      const res=await applyConfig(endpoint,{signal:deadline,method:"POST",headers:{"Content-Type":"application/json"},
        body:JSON.stringify({...change,revision:snapshot.revision})});
      const result=await res.json();
      received = true;
      if (!res.ok && res.status !== 400) setNeedsReload(true);
      if(!res.ok||!result.success) throw Error(result.error||"Không lưu được Running.");
      setIsAddDialogOpen(false);
      if (!toggle) setNotice("Changes applied.");
      if (result.snapshot) {
        const next: Snapshot = result.snapshot;
        if (JSON.stringify(next.zoneNames) === JSON.stringify(snapshot.zoneNames))
          next.zoneNames = snapshot.zoneNames;
        setSnapshot(next);
      }
      else await load();
    } catch(e) {
      if (!received) setNeedsReload(true);
      const reason = e instanceof Error ? e.message : "";
      if (deadline.aborted || /context deadline exceeded/i.test(reason)) {
        setNeedsReload(true);
        setError(/inspection activation preflight/i.test(reason)
          ? "Engine không hoàn tất chuẩn bị Inspection. Bấm Reload để kiểm tra cấu hình đang chạy."
          : "Hết thời gian chờ xác nhận. Bấm Reload để kiểm tra cấu hình đang chạy trước khi thử lại.");
      } else setError(reason || "Không xác nhận được kết quả. Vui lòng tải lại.");
    } finally {setPendingId(undefined);setBusy(false);}
  }
  function exportRules() {
    if(!snapshot) return;
    const link=document.createElement("a");
    link.href=URL.createObjectURL(new Blob([JSON.stringify(snapshot.policies,null,2)],{type:"application/json"}));
    link.download="enel-firewall-running.json"; link.click();
    setTimeout(()=>URL.revokeObjectURL(link.href),1000);
  }
  async function importRules(file:File) {
    if(file.size>2097152) {setError("Tệp JSON vượt quá 2 MiB.");return;}
    try {
      const policies=JSON.parse(await file.text());
      if(!Array.isArray(policies)||!policies.length) throw Error();
      if(confirm("Thay toàn bộ "+rules?.length+" luật Running bằng "+policies.length+" luật từ tệp JSON?"))
        await save({op:"import",policies});
    } catch {setError("Tệp phải chứa danh sách luật JSON.");}
  }
  const locked=busy||!snapshot||needsReload;
  const [drag,setDrag]=useState<{id:string;target:string}|null>(null);
  const positions = useMemo(() => new Map(rules?.map((r,i)=>[r.id,i+1])), [rules]);
  const hidden=filteredRules.length!==rules?.length;
  const canReorder=!hidden&&filteredRules.length>1&&!isAddDialogOpen;
  const movable = !locked && canReorder;
  function move(id:string,target?:string){
    setDrag(null);
    if(movable&&target&&id!==target&&positions.has(id)&&positions.has(target))
      void save({op:"move",id,target});
  }
  const profiles = useMemo(() => new Map(snapshot?.policies.map(p=>[p.id,p])), [snapshot]);
  // Block competing actions without forcing every control through :disabled on each toggle.
  function blockWhileSaving(event: React.SyntheticEvent) {
    if (!locked) return;
    event.preventDefault();
    event.stopPropagation();
  }
  const shift = (id:string, position:number, offset:number) =>
    move(id, rules?.[position - 1 + offset]?.id);
  // Memoized cells dispatch against the latest committed revision and order.
  const actions = useRef({save, openForm, shift});
  useLayoutEffect(() => { actions.current = {save, openForm, shift}; });

  return (
    <div className="p-6 space-y-4">
      {!isAddDialogOpen && error && <div role="alert" className="text-fw-danger">{error} <Button disabled={busy} onClick={()=>load()}>Reload</Button></div>}
      {notice && <p role="status">{notice}</p>}
      {busy && !pendingId && <p role="status">Loading Running…</p>}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold text-fw-heading">Firewall Rules</h1>
        </div>
        <div className="flex items-center space-x-2">
          <Button disabled={locked} variant="outline" size="sm" onClick={exportRules}>
            <Download className="w-4 h-4 mr-2" />
            Export
          </Button>
          <input type="file" id="import-policies" hidden accept=".json" onChange={e=>{
            const file=e.target.files?.[0];e.target.value="";if(file) void importRules(file);
          }}/>
          <Button disabled={locked} variant="outline" size="sm" onClick={()=>document.getElementById("import-policies")?.click()}>
            <Upload className="w-4 h-4 mr-2" />
            Import
          </Button>
          <Dialog open={isAddDialogOpen} onOpenChange={open=>{if(!busy){if(open)openForm();else closeForm();}}}>
            <DialogTrigger asChild>
              <Button disabled={locked}>
                <Plus className="w-4 h-4 mr-2" />
                Add Rule
              </Button>
            </DialogTrigger>
            {snapshot && isAddDialogOpen && <RuleEditor initial={newRule} snapshot={snapshot} needsReload={needsReload} busy={busy} error={error}
              dirty={()=>{dirty.current=true}} close={closeForm} reload={()=>{if(closeForm())void load()}}
              save={rule=>save({op:newRule.id?"edit":"add",id:newRule.id||undefined,rule})}/>}
          </Dialog>
        </div>
      </div>

      {/* Filters */}
      <Card>
        <CardContent style={{padding:"10px 16px"}}>
          <div className="fw-filters flex flex-wrap items-center gap-3">
            <div className="flex-1 max-w-md">
              <div className="relative">
                <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 text-fw-muted w-4 h-4" />
                <Input
                  placeholder="Search rules..."
                  value={searchTerm}
                  onChange={(e) => setSearchTerm(e.target.value)}
                  className="pl-10"
                />
              </div>
            </div>
            <Select value={actionFilter} onValueChange={setActionFilter}>
              <SelectTrigger className="w-32">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Actions</SelectItem>
                <SelectItem value="allow">Allow</SelectItem>
                <SelectItem value="deny">Deny</SelectItem><SelectItem value="reject">Reject</SelectItem>
              </SelectContent>
            </Select>
            <Select value={statusFilter} onValueChange={setStatusFilter}>
              <SelectTrigger className="w-32">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Status</SelectItem>
                <SelectItem value="enabled">Enabled</SelectItem>
                <SelectItem value="disabled">Disabled</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </CardContent>
      </Card>

      {/* Rules Table */}
      <Card>
        {hidden && (!locked || pendingId) && <div className="px-4 py-2 text-fw-muted">Clear filters to reorder</div>}
        <CardContent style={{padding:0}}>
          <div className="overflow-x-auto">
            <fieldset disabled={locked && !pendingId} className="min-w-0 border-0 p-0">
            <table className="w-full rule-list" aria-disabled={locked}
              onClickCapture={blockWhileSaving} onDragStartCapture={blockWhileSaving}
              onKeyDownCapture={event => {
                if (event.key === "ArrowUp" || event.key === "ArrowDown") blockWhileSaving(event);
              }} aria-label={"Firewall Rules ("+filteredRules.length+")"}>
              <thead>
                <tr className="border-b border-fw-line">
                  <th scope="col" className="text-left px-4" title="First matching enabled rule wins">#</th>
                  <th className="text-left py-3 px-4 font-medium text-fw-heading">Name</th>
                  <th className="text-left py-3 px-4 font-medium text-fw-heading">Source</th>
                  <th className="text-left py-3 px-4 font-medium text-fw-heading">Destination</th>
                  <th className="text-left py-3 px-4 font-medium text-fw-heading">Service</th>
                  <th className="text-left font-medium text-fw-heading">Mode</th>
                  <th className="text-left py-3 px-4 font-medium text-fw-heading">Action</th>
                  <th className="text-left py-3 px-4 font-medium text-fw-heading">Schedule</th>
                  <th className="text-left py-3 px-4 font-medium text-fw-heading">Status</th>
                  <th className="text-left py-3 px-4 font-medium text-fw-heading">Hits</th>
                  <th className="text-left py-3 px-4 font-medium text-fw-heading">Actions</th>
                </tr>
              </thead>
              <tbody>
                {filteredRules.map((rule,index) => (
                  <tr key={rule.id} className="border-b border-fw-line hover:bg-fw-canvas"
                    draggable={canReorder}
                    data-moving={drag?.id===rule.id}
                    data-drop={drag?.target===rule.id&&drag.id!==rule.id?
                      (positions.get(drag.id)!<index+1?"after":"before"):undefined}
                    onDragStart={e=>{
                      if(!movable){e.preventDefault();return}
                      e.dataTransfer.effectAllowed="move";
                      e.dataTransfer.setData("application/x-enel-rule",rule.id);
                      setDrag({id:rule.id,target:rule.id});
                    }}
                    onDragOver={e=>{
                      if(!drag||!movable)return;
                      e.preventDefault();
                      e.dataTransfer.dropEffect="move";
                      if(drag.target!==rule.id)setDrag({...drag,target:rule.id});
                    }}
                    onDrop={e=>{
                      e.preventDefault();
                      if(drag&&e.dataTransfer.getData("application/x-enel-rule")===drag.id)
                        move(drag.id,rule.id);
                    }}
                    onDragEnd={()=>setDrag(null)}>
                    <RuleCells {...rule} position={positions.get(rule.id)!}
                      zoneNames={snapshot?.zoneNames} actions={actions}
                      applications={profiles.get(rule.id)?.applications?.join(", ")}
                      pending={pendingId===rule.id} movable={canReorder} />
                  </tr>
                ))}
              </tbody>
            </table>
            </fieldset>
          </div>
        </CardContent>
      </Card>
    </div>
  );
} 

type RuleCellsProps = FirewallRule & {
  position: number;
  applications?: string;
  zoneNames: Snapshot["zoneNames"];
  pending: boolean;
  movable: boolean;
  actions: React.RefObject<{
    save: (change: {op:string;id:string}) => Promise<void>;
    openForm: (rule: FirewallRule) => void;
    shift: (id:string, position:number, offset:number) => void;
  }>;
};

const RuleCells = memo(function RuleCells({
  position, applications, zoneNames, pending, movable, actions, ...rule
}: RuleCellsProps) {
  const getActionBadge = (action: string) => {
    return action === "allow" ? (
      <Badge className="bg-fw-success/10 text-fw-success border-fw-success/30">Allow</Badge>
    ) : (
      <Badge className="bg-fw-danger/10 text-fw-danger border-fw-danger/30">{action==="deny"?"Deny":action==="reject"?"Reject":action}</Badge>
    );
  };
  return <>
    <td className="w-14">
      <button type="button" disabled={!movable} className="rule-grip"
        aria-label={"Move "+rule.name} aria-keyshortcuts="ArrowUp ArrowDown"
        title="Drag to reorder or use arrow keys"
        onKeyDown={e=>{
          if(e.key!=="ArrowUp"&&e.key!=="ArrowDown")return;
          e.preventDefault();
          if(!e.repeat)actions.current.shift(rule.id,position,e.key==="ArrowUp"?-1:1);
        }}>
        <GripVertical size={16}/>{position}
      </button>
    </td>
    <td className="py-3 px-4">
      <div>
        <div className="font-medium text-fw-heading">{rule.name}</div>
      </div>
    </td>
    <RuleEndpoint address={rule.source} zones={rule.sourceZones} zoneNames={zoneNames}/>
    <RuleEndpoint address={rule.destination} zones={rule.destinationZones} zoneNames={zoneNames}/>
    <td>
      {rule.sourcePort && <div>From {rule.sourcePort}</div>}
      <div className="rule-tags">{rule.service.split(",").map((service,i)=>
        <span className="service-pill" key={i}>{serviceLabel(service)}</span>
      )}</div>
    </td>
    <td>
      {rule.mode && rule.mode!=="None" ? <Badge variant="outline">{rule.mode}</Badge> : "\u2014"}
      {!!applications && <div className="text-fw-muted">Apps: {applications}</div>}
    </td>
    <td>
      <div className="flex items-center">
        {getActionBadge(rule.action)}
      </div>
    </td>
    <td className="py-3 px-4">
      <div className="flex items-center space-x-2">
        <Clock className="w-4 h-4 text-fw-muted" />
        <span className="text-ui-body">{rule.schedule}</span>
      </div>
    </td>
    <td className="py-3 px-4">
      <div className="flex items-center space-x-2">
        <Switch
          aria-busy={pending}
          checked={rule.status === "enabled"}
          disabled={pending} aria-label={"Status "+rule.name} onCheckedChange={() => actions.current.save({op:"toggle",id:rule.id})}
        />
        <span className="sr-only">{rule.status === "enabled" ? "Enabled" : "Disabled"}</span>
      </div>
    </td>
    <td className="py-3 px-4">
      <div className="text-ui-body font-medium"><span title="API chưa cung cấp bộ đếm theo luật">—</span></div>
    </td>
    <td className="py-3 px-4">
      <div className="flex items-center space-x-2">
        <Button
          variant="ghost"
          size="sm"
          disabled={pending} aria-label={"Edit "+rule.name} onClick={() => actions.current.openForm(rule)}
        >
          <Edit className="w-4 h-4" />
        </Button>
        <Button
          variant="ghost"
          size="sm"
          disabled={pending} aria-label={"Delete "+rule.name} onClick={() => confirm("Xóa "+rule.name+" khỏi Running?") && actions.current.save({op:"delete",id:rule.id})}
        >
          <Trash2 className="w-4 h-4" />
        </Button>
      </div>
    </td>
  </>;
});
