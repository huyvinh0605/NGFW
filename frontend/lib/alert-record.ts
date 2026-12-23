type AlertTuple = {src_ip?:string;dst_ip?:string;src_port?:number;dst_port?:number};
import catalog from './crs-messages.json';
export type EventRecord={
 event_id:string;source?:string;category?:string;verdict?:string;observed_at?:string;ingested_at?:string;signature_id?:number;signature?:string;severity?:string;
 flow_tuple?:AlertTuple;capture_mode?:string;enforcement?:{status?:string;requested_action?:string};observed_tuple?:AlertTuple;packet_verdict?:string;
 protocol_raw?:string;web?:{backend:string;bundle_id?:string;bundle_digest?:string;anomaly_score?:number;body_preview?:{text?:string;truncated?:boolean}};alert_count?:number;connection?:{source_ip:string;destination_ip:string;source_port?:number;destination_port?:number};
 inspection?:{alerts?:{signature_id?:string;category?:string;message?:string;severity?:string}[]};decision?:{verdict:string};
 context?:{host?:string;scheme?:string;method?:string;path?:string};
};
export type Row={id:string;time:string;source:string;name:string;request:string;from?:string;to?:string;fromPort?:number;toPort?:number;result?:string;severity?:string;evidence?:{label:string;value:string}[];score?:number;protocol?:string;preview?:string;truncated?:boolean;rules:string[]};
export function normalize(e:EventRecord,ids:boolean):Row|null{
 const hits=e.inspection?.alerts??[];
 if(ids?(!e.signature_id && !(e.source?.toUpperCase()==="ML" && (e.signature||e.category))):(!e.web||!(e.alert_count||hits.length)))return null;
 const engines:Record<string,string>={SURICATA:"Suricata",ML:"ML",SQUID_ICAP_MODSECURITY:"ModSecurity",LEGACY_SURICATA:"Suricata"};
 const messages:Record<string,string> = e.web?.bundle_id===catalog.bundle && e.web?.bundle_digest===catalog.digest ? catalog.messages : {};
 const ruleMessage=(hit:typeof hits[number])=>{
  const msg=hit.message && hit.message!=="WAF_RULE_MATCH"?hit.message:messages[hit.signature_id??""];
  return msg?.replace(/\s*\(Total Score:\s*%\{TX\.[A-Z0-9_]*ANOMALY_SCORE\}\)/gi,"");
 };
 const evidence:{label:string;value:string}[]=[];
 if(!ids && hits.some(h=>h.signature_id==="911100") && e.context?.method)
   evidence.push({label:"Request method",value:e.context.method});
 if(!ids && hits.some(h=>h.signature_id==="920350") && e.context?.host)
   evidence.push({label:"Request host",value:e.context.host});
 const engine=ids?(engines[String(e.source).toUpperCase()]??e.source):
   engines[e.web?.backend??""];
 const raw=(ids?e.packet_verdict:e.decision?.verdict)?.toUpperCase();
 const tuple=e.observed_tuple??e.flow_tuple;
 const levels=["EMERGENCY","ALERT","CRITICAL","HIGH","ERROR","WARNING","MEDIUM","NOTICE","LOW","INFO","DEBUG"];
 const severity=levels.find(level=>hits.some(h=>h.severity?.toUpperCase()===level))??hits.find(h=>h.severity)?.severity;
 const action=ids && e.verdict==="UNKNOWN"?"Unknown":
   ids && e.enforcement?.status==="APPLIED" && e.enforcement.requested_action==="DROP"?"Blocked":
   ids && e.verdict==="DROP" && !raw?"Drop reported":
   raw && ["BLOCK","BLOCKED","DROP","DROPPED"].includes(raw)?"Blocked":
   raw && ["ALLOW","ALLOWED","ACCEPT","PASS"].includes(raw)?"Allowed":raw || (ids&&e.verdict==="ALERT"?"Alert only":undefined);
 return {id:(ids?'ids:':'waf:')+e.event_id,time:e.observed_at||e.ingested_at||'',source:engine||"Unknown",
 name:ids?e.signature||e.category||String(e.signature_id):hits.map(ruleMessage).find(Boolean)||"ModSecurity alert",
 evidence,score:e.web?.anomaly_score,protocol:e.context?.scheme?.toUpperCase()||({"6":"TCP","17":"UDP","1":"ICMP"} as Record<string,string>)[e.protocol_raw??""]||e.protocol_raw,preview:e.web?.body_preview?.text,truncated:e.web?.body_preview?.truncated,
 request:[e.context?.method,e.context?.path].filter(Boolean).join(' ')||'—',
 from:ids?tuple?.src_ip:e.connection?.source_ip,to:ids?tuple?.dst_ip:e.connection?.destination_ip,
 fromPort:ids?tuple?.src_port:e.connection?.source_port,toPort:ids?tuple?.dst_port:e.connection?.destination_port,
 severity:ids?e.severity:severity,result:action,
 rules:ids?(e.signature_id?[String(e.signature_id)]:[]):hits.map(h=>[h.signature_id,ruleMessage(h)].filter(Boolean).join(' · '))};
}
