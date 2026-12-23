import { invalidateSamples } from './live-query';

// Every collection shares one Running revision. Keep this lock across navigation.
let active: Promise<Response> | undefined;
export async function applyConfig(url: string, options: RequestInit) {
  if (active) throw Error('Another change is being applied. Reload before retrying.');
  active = fetch(url, options).then(async response => {
    const data = await response.arrayBuffer();
    return new Response(data, {status:response.status, headers:response.headers});
  });
  try {
    return await active;
  } finally {
    active = undefined;
    invalidateSamples();
    if (typeof BroadcastChannel !== 'undefined') {
      const channel = new BroadcastChannel('enel-running');
      channel.postMessage('refresh');
      channel.close();
    }
  }
}

export async function waitForApply() {
  if (active) await active.catch(() => undefined);
}
