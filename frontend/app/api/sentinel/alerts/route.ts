import {NextRequest} from 'next/server';
import {readSentinel,sentinelReply} from '@/lib/sentinel-server';
import {normalize,type EventRecord} from '@/lib/alert-record';
export const dynamic='force-dynamic';
export async function GET(req:NextRequest){
  const q=req.nextUrl.searchParams, source=q.get('source'), after=q.get('after')||'0';
  if(!/^\d{1,20}$/.test(after) || !['ids','waf'].includes(source||'')) return sentinelReply({error:'Invalid alert query'},400);
  const path=source==='ids'?'/api/v1/security/events':'/api/v1/request-gate/evidence';
  const upstream=await readSentinel(req,path+'?limit=50&after_sequence='+after);
  if(!upstream.ok)return upstream;
  const {data}=await upstream.json();
  if(!data || (data.items!=null && !Array.isArray(data.items)))return sentinelReply({error:'Invalid alert page'},502);
  const items=(data.items??[]).map((e:EventRecord)=>normalize(e,source==='ids')).filter(Boolean);
  return sentinelReply({data:{items,next_sequence:data.next_sequence,has_more:data.has_more,reset_required:data.reset_required}});
}
