import { NextRequest, NextResponse } from 'next/server';

export function sentinelReply(body: unknown, status = 200) {
  return NextResponse.json(body, { status, headers: { 'Cache-Control': 'no-store' } });
}

export async function readSentinel(request: NextRequest, path: string, deadline?: AbortSignal) {
  const host = request.headers.get('host') ?? '';
  if (!/^(127\.0\.0\.1|localhost)(:\d+)?$/.test(host) || request.headers.get('sec-fetch-site') === 'cross-site') {
    return sentinelReply({ error: 'Dữ liệu NGFW khả dụng trên máy chạy ENEL.' }, 403);
  }
  const credential = process.env.ENEL_NGFW_DASHBOARD_CREDENTIAL;
  if (!credential) return sentinelReply({ error: 'ENEL chưa có kết nối đến NGFW.' }, 503);

  const base = process.env.NGFW_API_URL || 'http://192.168.100.1:8080';
  try {
    const response = await fetch(new URL(path, base), {
      headers: { Authorization: `Bearer ${credential}` },
      cache: 'no-store',
      signal: AbortSignal.any([request.signal, AbortSignal.timeout(7000), ...(deadline ? [deadline] : [])]),
      redirect: 'error',
    });
    if (!response.ok) {
      const message = response.status === 404 ? 'Không tìm thấy bản ghi trên NGFW.' : `NGFW trả HTTP ${response.status}.`;
      return sentinelReply({ error: message }, response.status === 404 ? 404 : 502);
    }
    return sentinelReply(await response.json());
  } catch {
    return sentinelReply({ error: 'Không đọc được API NGFW.' }, 502);
  }
}
