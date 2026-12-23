"use client";
import {Fragment,useEffect,useState} from "react";
import {Badge} from "@/components/ui/badge";
import {Input} from "@/components/ui/input";
import {Dialog,DialogContent,DialogHeader,DialogTitle,DialogDescription} from "@/components/ui/dialog";
import {ArrowRight, ShieldCheck, Fingerprint, ChevronRight} from "lucide-react";
import styles from "./detail.module.css";
import type {Row} from "@/lib/alert-record";

function Status({value}:{value?:string}){
 return <Badge variant={/^(critical|emergency|blocked)$/i.test(value??"")?"destructive":"outline"}>{value||"—"}</Badge>;
}
export default function Alerts(){
 const [expanded, setExpanded] = useState<string | null>(null);
 const [rows,setRows]=useState<Row[]>([]),[selected,select]=useState<Row|null>(null);
 const [source,setSource]=useState("All"),[query,setQuery]=useState(""),[notice,setNotice]=useState("Loading…");
 useEffect(()=>{
  const ctrl = new AbortController();
  const failures = new Map<string,string>();
  function follow(source: 'ids' | 'waf') {
    let cursor = 0;
    let timer: ReturnType<typeof setTimeout>;
    let retry = 5000;
    async function load() {
      let delay = 5000;
      try {
        const res = await fetch('/api/sentinel/alerts?source='+source+'&after='+cursor,
          {cache:'no-store', signal:ctrl.signal});
        if (!res.ok) throw Error();
        const {data} = await res.json();
        if (ctrl.signal.aborted) return;
        failures.delete(source);
        if (data.reset_required) {
          cursor = 0;
          setRows(old=>old.filter(row=>!row.id.startsWith(source+':')));
          failures.set(source,'Alert history reset');
        } else {
          const batch: Row[] = data.items;
          if (batch.length) setRows(old=>{
            const unique = new Map([...old,...batch].map(row=>[row.source+':'+row.id,row]));
            return Array.from(unique.values()).sort((a,b)=>Date.parse(b.time)-Date.parse(a.time)).slice(0,500);
          });
          if (data.has_more && data.next_sequence > cursor) delay = 500;
          cursor = data.next_sequence || cursor;
        }
        retry = 5000;
      } catch {
        failures.set(source,(source==='ids'?'Suricata':'ModSecurity')+' unavailable');
        delay = retry;
        retry = Math.min(30000,retry*2);
      }
      if (!ctrl.signal.aborted) {
        setNotice(Array.from(failures.values()).join(' \u00b7 '));
        timer = setTimeout(load, delay);
      }
    }
    void load();
    return () => clearTimeout(timer);
  }
  const stopIDS = follow('ids');
  const stopWAF = follow('waf');
  return () => {ctrl.abort(); stopIDS(); stopWAF()};
 },[]);
 const visible=rows.filter(r=>(source==="All"||source===r.source)&&[r.name,r.request,r.from,r.to,...r.rules].join(" ").toLowerCase().includes(query.toLowerCase()));
 const groups = new Map<string, Row[]>();
 for (const row of visible) {
   const id = row.from && row.from !== '—' ? row.from : row.source + ':' + row.id;
   const entries = groups.get(id);
   if (entries) entries.push(row);
   else groups.set(id,[row]);
 }
 return <main className="space-y-4"><h1 className="text-3xl font-bold">Alert</h1>
 <div className="flex gap-3"><Input aria-label="Search alerts" placeholder="Search signature, IP or rule ID" value={query} onChange={e=>setQuery(e.target.value)}/><select aria-label="Engine" value={source} onChange={e=>setSource(e.target.value)}>{["All","Suricata","ModSecurity","ML"].map(s=><option key={s}>{s}</option>)}</select></div>
 {notice&&<p role="status">{notice}</p>}
 <div className="overflow-x-auto border rounded"><table className="w-full text-left"><thead><tr>{["Time","Source IP","Destination","Request","Severity","Action","Engine","Chi tiết"].map(t=><th className="p-3" key={t}>{t}</th>)}</tr></thead>
 <tbody>{Array.from(groups, ([id, entries]) => {
   const first = entries[0];
   const open = expanded === id;
   const distinct = (field: 'severity' | 'result' | 'source') =>
     Array.from(new Set(entries.map(r => r[field] || '—')));
   const common = (field: 'to' | 'request') => {
     const values = new Set(entries.map(r => r[field] || '—'));
     return values.size === 1 ? first[field] || '—' : values.size + (field === 'to' ? ' đích' : ' request');
   };
   return <Fragment key={id}>
     {entries.length > 1 && <tr className="border-t">
       <td className="p-3">{new Date(first.time).toLocaleString()}</td>
       <td className="p-3 font-mono">{first.from} <Badge variant="outline">×{entries.length}</Badge></td>
       <td className="p-3">{common('to')}</td><td className="p-3">{common('request')}</td>
       {(['severity','result','source'] as const).map(field => <td key={field} className="p-3"><div className="flex gap-1 flex-wrap">
         {distinct(field).map(v => <Status key={v} value={v}/>)}
       </div></td>)}
       <td className="p-3"><button aria-expanded={open} className="underline" onClick={() => setExpanded(open ? null : id)}>{open ? 'Thu gọn' : 'Xem nhóm'}</button></td>
     </tr>}
     {(entries.length === 1 || open) && entries.map(r=><tr key={r.source+':'+r.id} className="border-t">{[new Date(r.time).toLocaleString(),r.from,r.to,r.request].map((v,i)=><td key={i} className="p-3">{v||"—"}</td>)}{[r.severity,r.result,r.source].map((v,i)=><td key={i} className="p-3"><Status value={v}/></td>)}<td className="p-3"><button className="underline" onClick={()=>select(r)}>Chi tiết</button></td></tr>)}
   </Fragment>;
 })}</tbody></table>
 {!notice&&!visible.length&&<p className="p-4">No matching alerts.</p>}</div>
 <Dialog open={!!selected} onOpenChange={open=>{if(!open)select(null)}}>
 {selected&&<DialogContent className={styles.dialog}>
   <DialogHeader className={styles.header}>
     <DialogDescription className={styles.meta}><ShieldCheck size={15}/>{selected.source}<span>·</span>{new Date(selected.time).toLocaleString()}</DialogDescription>
     <DialogTitle className={styles.title}>{selected.name}</DialogTitle>
     <div className={styles.chips}>
       <span data-tone={selected.result==="Allowed"?"pass":selected.result==="Blocked"?"stop":"neutral"}>{selected.result||"—"}</span>
       <span data-tone={/critical|emergency|high/i.test(selected.severity||"")?"stop":"neutral"}>Severity · {selected.severity||"—"}</span>
     </div>
   </DialogHeader>
   <div className={styles.body}>
     <div className={styles.connection}>
       <div><small>Source IP</small><code>{selected.from||"—"}</code><small>Source Port</small><code>{selected.fromPort ?? "—"}</code></div>
       <ArrowRight size={18} aria-hidden="true"/>
       <div><small>Destination IP</small><code>{selected.to||"—"}</code><small>Destination Port</small><code>{selected.toPort ?? "—"}</code></div>
     </div>
     <div className={styles.request}><small>Request</small><div>{selected.protocol&&<b>{selected.protocol}</b>} <code>{selected.request}</code></div></div>
     <section className={styles.evidence}><h3><Fingerprint size={17}/>Detection Evidence</h3>
       {selected.evidence?.map(e=><div className={styles.fact} key={e.label}><small>{e.label}</small><code>{e.value}</code></div>)}
       {selected.preview?<div className={styles.payload}><small>Request body preview{selected.truncated?" (truncated)":""}</small><pre>{selected.preview}</pre></div>:!selected.evidence?.length?<p className="text-fw-muted">Không có dữ liệu bằng chứng chi tiết trong bản ghi.</p>:null}
     </section>
     <details className={styles.rules}><summary><ChevronRight size={15}/>Matched Rules <b>{selected.rules.length}</b></summary><ul>{selected.rules.map((v,i)=><li key={i}>{v}</li>)}</ul></details>
   </div>
 </DialogContent>}</Dialog></main>
}