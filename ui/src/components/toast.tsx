// Short messages at the bottom of the screen: what was done, and what failed.
import { signal } from '@preact/signals';
import { ApiError } from '../api';
import { t } from '../i18n';
import { Icon } from './icons';

interface Toast {
  id: number;
  kind: 'ok' | 'error' | 'info';
  text: string;
}

const toasts = signal<Toast[]>([]);
let next = 1;
/** Toasts shown at once, at most. */
const MAX_TOASTS = 4;

function show(kind: Toast['kind'], text: string, ms: number) {
  const id = next++;
  toasts.value = [...toasts.value, { id, kind, text }].slice(-MAX_TOASTS);
  setTimeout(() => dismiss(id), ms);
}

function dismiss(id: number) {
  toasts.value = toasts.value.filter((x) => x.id !== id);
}

/** The text of an error, as a person reads it. */
export function errorText(e: unknown): string {
  if (e instanceof ApiError) {
    if (e.http === 0) return t('error.unreachable');
    let s = e.message || t('error.http', { status: e.http });
    if (e.statusName && !s.includes(e.statusName)) s += ` (${e.statusName})`;
    return s;
  }
  return e instanceof Error ? e.message : String(e);
}

export const toast = {
  ok: (text: string) => show('ok', text, 3500),
  info: (text: string) => show('info', text, 5000),
  error: (e: unknown, prefix?: string) => show('error', prefix ? `${prefix}: ${errorText(e)}` : errorText(e), 7000),
};

export function Toasts() {
  return (
    <div class="toasts" role="status" aria-live="polite">
      {toasts.value.map((x) => (
        <div key={x.id} class={`toast toast-${x.kind}`} role={x.kind === 'error' ? 'alert' : undefined}>
          <Icon name={x.kind === 'error' ? 'warn' : x.kind === 'ok' ? 'check' : 'info'} />
          <span>{x.text}</span>
          <button type="button" class="icon-btn" aria-label={t('action.dismiss')} onClick={() => dismiss(x.id)}>
            <Icon name="x" size={16} />
          </button>
        </div>
      ))}
    </div>
  );
}
