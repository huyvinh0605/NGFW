"use client";
import {useLiveQuery} from "@/lib/live-query";
import {applyConfig, waitForApply} from "@/lib/config-write";
import {useEffect,useState} from "react";
import {Pencil,X} from "lucide-react";
import {zoneTone} from "./zone-view";
import {Button} from "@/components/ui/button";
import {Dialog,DialogContent,DialogTitle} from "@/components/ui/dialog";

const unassigned = "\u0000";
type Row={mode?:string,id:string,name:string,description?:string,zone_id?:string,system_name?:string,ipv4_addresses?:string[],ipv6_addresses?:string[],mtu?:number,admin_state?:boolean};
type Kind="zones"|"interfaces";
type Collection={applyAvailable?:boolean,rows:Row[],revision:string};
const url=(kind:Kind)=>"/api/sentinel/network?kind="+kind;
export default function Interfaces(){
 const [data,setData]=useState<Record<Kind,Collection>>(),[nics,setNics]=useState<string[]>([]),[filter,setFilter]=useState(""),[error,setError]=useState(""),[busy,setBusy]=useState(false);
 const [needsReload,setNeedsReload] = useState(false);
 const [editor,edit]=useState<{kind:Kind,row:Row,existing:boolean}|null>(null);
 async function refresh(){
   await waitForApply();
   const response = await fetch('/api/sentinel/network?kind=inventory', {cache:'no-store'});
   const result = await response.json();
   if (!response.ok) throw Error(result.error);
   const {zones, interfaces}: Record<Kind,Collection> = result;
   if(zones.revision!==interfaces.revision) throw Error("Running configuration changed. Reload.");
   setNeedsReload(false);
   setData({zones,interfaces});
   setFilter(current=>zones.rows.some(z=>z.id===current)||current===unassigned&&interfaces.rows.some(i=>!i.zone_id)?current:"");
   
 }
 useEffect(()=>{void refresh().catch(e=>setError(e.message))},[]);
 const [inventoryRefresh, updateInventory] = useState(0);
 const inventory = useLiveQuery<string[]>('/api/sentinel/dashboard?fields=nics',false,inventoryRefresh);
 useEffect(() => {
   setNics(inventory.data ?? []);
   if (inventory.error) setError('NIC inventory unavailable.');
 }, [inventory.data, inventory.error]);
 async function save(kind:Kind,rows:Row[]){
  if(!data||busy||needsReload)return;
  setBusy(true);setError("");
  try{
   const apply=async (detachZone?:string)=>{
     const response=await applyConfig(url(kind),{
       method:"POST",headers:{"Content-Type":"application/json"},
       body:JSON.stringify({rows,revision:data[kind].revision,detachZone})
     });
     const body = await response.json();
     if (!response.ok && response.status !== 400 && !body.detachZone) {
       setNeedsReload(true);
       // Re-read Running after a rejected write. Never replay the mutation.
       try {
         await refresh();
         edit(null);
       } catch {
         setNeedsReload(true);
       }
     }
     return body;
   };
   let result=await apply();
   if(result.detachZone && kind==="interfaces"){
     if(!confirm(result.error+" Remove this zone from the listed Admission rules and delete the interface?"))return;
     result=await apply(result.detachZone);
   }
   if(!result.success)throw Error(result.error||"Apply failed.");
   edit(null);setNeedsReload(true);await refresh();
  }catch(e){setError(String(e))}finally{setBusy(false)}
 }
 function open(kind:Kind,row:Row,existing=false){setError("");edit({kind,row,existing})}
 function remove(kind:Kind,row:Row){if(data&&confirm("Remove "+row.name+" and apply now?"))void save(kind,data[kind].rows.filter(i=>i.id!==row.id))}
 const row=editor?.row;
 function field(key:keyof Row,value:unknown){if(editor)edit({...editor,row:{...editor.row,[key]:value}})}
 const unsupported=data?.interfaces.applyAvailable===false||data?.zones.applyAvailable===false;
 const readonly=needsReload||unsupported||busy;
 const message=error&&<p className="sticky top-0 z-10 bg-background p-3 border" role="alert">{error} <button onClick={()=>{edit(null);refresh().then(()=>setError("")).catch(e=>setError(e.message))}}>Reload</button></p>;
 const zones=data?.zones.rows??[];
 const groups=zones.map(z=>z.id);
 if(data?.interfaces.rows.some(i=>!i.zone_id)) groups.push(unassigned);
 const label=(id:string)=>id===unassigned?"Unassigned / Trunk":zones.find(z=>z.id===id)?.name||id;
 const tone=(id:string)=>id===unassigned?"unassigned":zoneTone(id);
 return <main className="p-6 space-y-4"><header className="flex items-center justify-between"><h1>Interfaces</h1><Button disabled={!data||readonly} onClick={()=>open("zones",{id:"",name:""})}>+ Add zone</Button></header>{unsupported&&<p role="status" className="sticky top-0 z-10 bg-background p-3 border">Read-only: the NGFW API on this VM does not support applying interface and zone changes.</p>}{message}
 <nav className="zone-filter-tabs">{["",...groups].map(g=><button key={g} aria-pressed={filter===g} className={"zone-tone-"+tone(g)} onClick={()=>setFilter(g)}>{g&&<span className="zone-color-dot"/>}{g?label(g):"All"}</button>)}</nav>
 <div className="zone-interface-groups">{data&&groups.filter(g=>!filter||filter===g).map(g=>{
 const members=data.interfaces.rows.filter(i=>(i.zone_id||unassigned)===g);
 const zone=data.zones.rows.find(z=>z.id===g);
 return <section key={g} className={"zone-interface-group zone-tone-"+tone(g)}><header className="zone-group-heading"><span className="zone-tag"><i className="zone-color-dot"/>{label(g)}</span><small className="zone-interface-count">{members.length} {members.length===1?"interface":"interfaces"}</small>{zone&&<><Button className="fw-button" disabled={readonly || busy} onClick={()=>{updateInventory(n=>n+1);open("interfaces",{id:"",name:"",zone_id:zone?.id,mtu:1500,admin_state:true})}}>+ Add interface</Button><button disabled={readonly} type="button" aria-label={"Edit zone "+label(g)} title="Edit zone" onClick={()=>open("zones",zone,true)}><Pencil size={16}/></button><button type="button" aria-label={"Delete zone "+label(g)} title={members.length?"Move or remove the interfaces first":"Delete zone "+label(g)} disabled={readonly||busy||members.length>0||!zone} className="disabled:opacity-40" onClick={()=>zone&&remove("zones",zone)}><X size={16}/></button></>}</header>
 <div className="zone-interface-scroll"><table className="zone-interface-table w-full"><thead><tr><th>Interface</th><th>Description</th><th>Addresses</th><th aria-label="Actions"/></tr></thead><tbody>{!members.length&&<tr><td colSpan={4} className="zone-empty">No interfaces in this group.</td></tr>}{members.map(i=><tr key={i.id}><td><div className="zone-interface-name"><i className="zone-color-dot"/><strong>{i.system_name}</strong></div></td><td>{i.description||i.name}</td><td>{[...(i.ipv4_addresses??[]),...(i.ipv6_addresses??[])].join(", ")}</td><td><div className="zone-row-actions"><button disabled={readonly} aria-label={"Edit "+i.name} onClick={()=>open("interfaces",i,true)}><Pencil size={16}/></button><button aria-label={"Remove "+i.name} disabled={readonly||busy} onClick={()=>remove("interfaces",i)}><X size={14}/></button></div></td></tr>)}</tbody></table></div></section>})}</div>
 <Dialog open={!!editor} onOpenChange={v=>{if(!v&&!busy)edit(null)}}><DialogContent><DialogTitle>{editor?.existing?"Edit":"Add"} {editor?.kind==="zones"?"zone":"interface"}</DialogTitle>{row&&editor&&data&&<form className="grid gap-3" onSubmit={e=>{e.preventDefault();const id=row.id||(editor.kind==="zones"?row.name.trim().toLowerCase():row.system_name);if(!id)return;
 const list=data[editor.kind].rows;if(!editor.existing&&list.some(i=>i.id===id)){setError("ID already exists");return}
 const item={...(editor.kind==="interfaces"&&!editor.existing?{mode:"L3",ipv4_addresses:[],ipv6_addresses:[]}:{}),...row,id};
 void save(editor.kind,editor.existing?list.map(i=>i.id===id?item:i):[...list,item])}}>
 <label>Name <input required value={row.name} onChange={e=>field("name",e.target.value)}/></label>
 {editor.kind==="zones"?<label>Description <input value={row.description??""} onChange={e=>field("description",e.target.value)}/></label>:<>
 <label>Linux NIC <select required disabled={editor.existing} value={row.system_name??""} onChange={e=>field("system_name",e.target.value)}><option value="">Select NIC</option>{Array.from(new Set([...(row.system_name?[row.system_name]:[]),...nics.filter(n=>!data.interfaces.rows.some(i=>i.system_name===n))])).map(n=><option key={n}>{n}</option>)}</select></label>
 <label>Zone <select disabled={row.mode==="VLAN_PARENT"} value={row.zone_id??""} onChange={e=>field("zone_id",e.target.value)}>{!row.zone_id&&<option value="">Unassigned</option>}{data.zones.rows.map(z=><option value={z.id} key={z.id}>{z.name}</option>)}</select></label>
 <label>IPv4 addresses (CIDR) <input disabled={row.mode==="VLAN_PARENT"} defaultValue={row.ipv4_addresses?.join(", ")} onChange={e=>field("ipv4_addresses",e.target.value.split(",").map(v=>v.trim()).filter(Boolean))}/></label>
 <label>MTU <input required type="number" value={row.mtu} onChange={e=>field("mtu",Number(e.target.value))}/></label>
 <label><input type="checkbox" checked={row.admin_state} onChange={e=>field("admin_state",e.target.checked)}/> Enabled</label></>}
 {message}<Button disabled={readonly||busy} type="submit">Save &amp; Apply</Button></form>}</DialogContent></Dialog></main>
}
