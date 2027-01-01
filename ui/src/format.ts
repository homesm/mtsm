// How values look: durations, times, hex ids, sizes, setup codes, decoded attribute values.
import { lang, num, t } from './i18n';
import type { NodeId, NodeSummary, U64 } from './api';

export function hex(v: U64 | bigint | null | undefined, width = 4): string {
  if (v === null || v === undefined || v === '') return '—';
  try {
    return `0x${BigInt(v).toString(16).toUpperCase().padStart(width, '0')}`;
  } catch {
    return String(v);
  }
}

/** A number or a 64-bit number given as text, in decimal. */
export function dec(v: U64 | null | undefined): string {
  return v === null || v === undefined ? '—' : String(v);
}

export function duration(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  if (d) return t('time.dh', { d, h });
  if (h) return t('time.hm', { h, m });
  if (m) return t('time.ms', { m, s: sec });
  return t('time.s', { s: sec });
}

/** How long ago a time (ms since 1970) was, in words. */
export function ago(ms: number, now = Date.now()): string {
  const s = Math.round((now - ms) / 1000);
  if (s < 5) return t('time.just_now');
  if (s < 60) return t('time.s_ago', { n: s });
  if (s < 3600) return t('time.m_ago', { n: Math.floor(s / 60) });
  if (s < 86400) return t('time.h_ago', { n: Math.floor(s / 3600) });
  return dateTime(ms);
}

const dtf = new Map<string, Intl.DateTimeFormat>();
function fmt(kind: 'dt' | 'time'): Intl.DateTimeFormat {
  const k = `${lang.peek()}|${kind}`;
  let f = dtf.get(k);
  if (!f) {
    f = new Intl.DateTimeFormat(
      lang.peek(),
      kind === 'dt' ? { dateStyle: 'medium', timeStyle: 'short' } : { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false },
    );
    dtf.set(k, f);
  }
  return f;
}

export function dateTime(v: number | string | null | undefined): string {
  if (v === null || v === undefined) return '—';
  const d = new Date(v);
  if (Number.isNaN(d.getTime()) || d.getTime() <= 0) return '—';
  return fmt('dt').format(d);
}

export function clock(ms: number): string {
  const d = new Date(ms);
  return `${fmt('time').format(d)}.${String(d.getMilliseconds()).padStart(3, '0')}`;
}

export function bytes(n: number): string {
  if (n >= 1e9) return `${num(n / 1e9, 2)} GB`;
  if (n >= 1e6) return `${num(n / 1e6, 1)} MB`;
  if (n >= 1e3) return `${num(n / 1e3, 0)} KB`;
  return `${num(n)} B`;
}

/** A manual pairing code in groups: 1234-567-8901 (and -12345-12345 for the long form). */
export function manualCode(code: string): string {
  const d = code.replace(/\D/g, '');
  if (d.length === 11) return `${d.slice(0, 4)}-${d.slice(4, 7)}-${d.slice(7)}`;
  if (d.length === 21) return `${d.slice(0, 4)}-${d.slice(4, 7)}-${d.slice(7, 11)}-${d.slice(11, 16)}-${d.slice(16)}`;
  return code;
}

/** The name people see for a node. */
export function nodeName(n: NodeSummary | undefined, id?: NodeId): string {
  return n?.name || t('device.unnamed', { id: String(n?.node_id ?? id ?? '?') });
}

/** A value of the API in one line, as compact as it reads well. */
export function compact(v: unknown, max = 120): string {
  if (v === null || v === undefined) return 'null';
  if (typeof v === 'string') return JSON.stringify(v);
  if (typeof v !== 'object') return String(v);
  const s = JSON.stringify(v, null, 0).replace(/,"/g, ', "').replace(/":/g, '": ');
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

/** Whether a value is too long for one line. */
export function isLong(v: unknown): boolean {
  if (v === null || typeof v !== 'object') return typeof v === 'string' && v.length > 120;
  if (Array.isArray(v) && v.length > 6) return true;
  return JSON.stringify(v).length > 120;
}

export function pretty(v: unknown): string {
  return JSON.stringify(v, null, 2) ?? 'null';
}

/** Countdown text, m:ss. */
export function mmss(seconds: number): string {
  const s = Math.max(0, Math.ceil(seconds));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
}
