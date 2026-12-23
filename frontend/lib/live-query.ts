'use client';

import { useEffect, useRef, useState } from 'react';
import type { DashboardSnapshot } from './dashboard';

type Sample = { data: unknown; received: number };
const invalidations = new EventTarget();
const samples = new Map<string, Sample>();
const reads = new Map<string, Promise<Sample>>();
const dashboard = '/api/sentinel/dashboard';
const interval = 5000;

export function invalidateSamples() {
  samples.clear();
  reads.clear();
  invalidations.dispatchEvent(new Event("invalidate"));
}

if (typeof window !== 'undefined' && typeof BroadcastChannel !== 'undefined') {
  const changes = new BroadcastChannel('enel-running');
  changes.onmessage = invalidateSamples;
}

function readSample(url: string) {
  const existing = reads.get(url);
  if (existing) return existing;
  const pending = fetch(url, { cache: 'no-store', signal: AbortSignal.timeout(9000) })
    .then(async response => {
      const body = await response.json();
      if (!response.ok || !body.success || !body.data || (url === dashboard && !body.data.errors)) {
        if (response.status === 401 || response.status === 403) samples.clear();
        throw Error(body.error || 'NGFW data unavailable');
      }
      const sample = { data: body.data, received: performance.now() };
      if (reads.get(url) === pending) {
        samples.delete(url);
        samples.set(url, sample);
        const pages = Array.from(samples.keys()).filter(key => key.startsWith('/api/sentinel/sessions?'));
        if (pages.length > 10) samples.delete(pages[0]);
        const received = sample.received;
        setTimeout(() => {
          if (samples.get(url)?.received === received) samples.delete(url);
        }, 30000);
      }
      return sample;
    }).finally(() => {
      if (reads.get(url) === pending) reads.delete(url);
    });
  reads.set(url, pending);
  return pending;
}

export function useLiveQuery<T>(url: string, auto: boolean, refresh: number) {
  const [result, setResult] = useState<{url:string; data:T|null; error:string}>();
  const [loading, setLoading] = useState(true);
  const previous = useRef(refresh);
  useEffect(() => {
    let disposed = false;
    let running = false;
    let failures = 0;
    let invalidated = false;
    let timer: ReturnType<typeof setTimeout>;
    async function update(force: boolean) {
      if (disposed || running) return;
      clearTimeout(timer);
      invalidated = false;
      running = true;
      let delay = interval;
      try {
        const saved = samples.get(url);
        let sample = saved;
        if (force || !sample || performance.now() - sample.received >= interval) {
          setLoading(true);
          sample = await readSample(url);
        }
        if (disposed || samples.get(url) !== sample) return;
        delay = Math.max(1, interval - (performance.now() - sample.received));
        failures = 0;
        setResult({url, data: sample.data as T, error:''});
      } catch (err) {
        if (disposed) return;
        samples.delete(url);
        setResult({url, data:null, error: (err as Error).message});
        delay = Math.min(30000, interval * 2 ** failures++);
      } finally {
        running = false;
        if (!disposed) {
          setLoading(false);
          if (invalidated) timer = setTimeout(() => update(true), 0);
          else if (auto && !document.hidden) timer = setTimeout(() => update(false), delay);
        }
      }
    }
    function visible() {
      if (document.hidden) clearTimeout(timer);
      else if (auto) void update(false);
    }
    function invalidate() {
      invalidated = true;
      if (!running) void update(true);
    }
    invalidations.addEventListener('invalidate', invalidate);
    document.addEventListener('visibilitychange', visible);
    void update(previous.current !== refresh);
    previous.current = refresh;
    return () => {
      disposed = true;
      invalidations.removeEventListener('invalidate', invalidate);
      clearTimeout(timer);
      document.removeEventListener('visibilitychange', visible);
    };
  }, [url, auto, refresh]);
  const current = result?.url === url ? result : undefined;
  return {data:current?.data ?? null, error:current?.error ?? '', loading: loading || !current};
}

export function useDashboard(auto = true, refresh = 0) {
  return useLiveQuery<DashboardSnapshot>(dashboard, auto, refresh);
}
