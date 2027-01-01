// Routes in the location's hash (#/nodes/5), so that mtsm serves one page for all of them.
import { signal } from '@preact/signals';

export type Route =
  | { page: 'devices' }
  | { page: 'add' }
  | { page: 'node'; id: string; ep: number | null }
  | { page: 'settings' }
  | { page: 'system' }
  | { page: 'missing' };

export function parse(hash: string): Route {
  const [rawPath, query] = hash.replace(/^#/, '').split('?');
  const path = rawPath || '/';
  const params = new URLSearchParams(query ?? '');
  const parts = path.split('/').filter(Boolean);
  if (!parts.length) return { page: 'devices' };
  if (parts[0] === 'add' && parts.length === 1) return { page: 'add' };
  if (parts[0] === 'nodes' && parts[1] && parts.length === 2) {
    const ep = Number(params.get('ep'));
    return { page: 'node', id: decodeURIComponent(parts[1]), ep: params.has('ep') && Number.isInteger(ep) ? ep : null };
  }
  if (parts[0] === 'settings' && parts.length === 1) return { page: 'settings' };
  if (parts[0] === 'system' && parts.length === 1) return { page: 'system' };
  return { page: 'missing' };
}

export const route = signal<Route>(parse(location.hash));

window.addEventListener('hashchange', () => {
  route.value = parse(location.hash);
});

export function href(path: string): string {
  return `#${path}`;
}

export function navigate(path: string) {
  if (location.hash !== `#${path}`) location.hash = path;
}
