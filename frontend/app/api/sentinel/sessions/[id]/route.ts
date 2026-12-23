import { NextRequest } from 'next/server';
import { readSentinel, sentinelReply } from '@/lib/sentinel-server';
import type { EngineSession } from '@/lib/traffic';

export const dynamic = 'force-dynamic';

type RequestEvidence = { context?: { scheme?: string }; observed_at: string; decision?: { verdict?: string } };

export async function GET(request: NextRequest, context: { params: Promise<{ id: string }> }) {
  const { id } = await context.params;
  if (!/^sess-[0-9a-f]{32}$/.test(id)) return sentinelReply({ error: 'Session ID không hợp lệ.' }, 400);
  const response = await readSentinel(request, `/api/v1/sessions/${id}`);
  if (!response.ok) return response;
  const body = await response.json();
  const session: (EngineSession & { request_gate?: RequestEvidence[] }) | undefined = body.data?.session;
  if (!body.success || !session?.session_id) return sentinelReply({ error: 'NGFW trả chi tiết phiên không hợp lệ.' }, 502);

  // Only the HTTP scheme and verdict are needed here. Do not return captured requests.
  const { request_gate, ...details } = session;
  const latest = request_gate?.reduce<RequestEvidence | undefined>((current, record) => {
    if (record.context?.scheme !== 'http' && record.context?.scheme !== 'https') return current;
    return !current || Date.parse(record.observed_at) > Date.parse(current.observed_at) ? record : current;
  }, undefined);
  return sentinelReply({ success: true, data: { session: details, request: latest && {
    scheme: latest.context?.scheme, observed_at: latest.observed_at, verdict: latest.decision?.verdict,
  } } });
}
