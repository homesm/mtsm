// Every text the UI shows goes through t(). English is built in; another language is a file
// in src/locales/ with the same keys (missing ones fall back to English), loaded on demand
// by setLanguage. Plurals: a key `x_one` / `x_other` (and `x_few`, `x_many`, … as the
// language's plural rules need) is read with tn('x', count).
import { signal } from '@preact/signals';
import { en } from './locales/en';

export type Key = keyof typeof en;
export type Dict = Partial<Record<Key, string>>;
type PluralBase<K = Key> = K extends `${infer B}_other` ? B : never;
export type Params = Record<string, string | number>;

/** The languages there are, and how to load each one but English. */
const LOADERS: Record<string, () => Promise<Dict>> = {
  // de: () => import('./locales/de').then((m) => m.de),
};
export const languages = ['en', ...Object.keys(LOADERS)];

let dict: Dict = en;
let rules = new Intl.PluralRules('en');
/** The language shown; reading it in a component re-renders that component when it changes. */
export const lang = signal('en');

const LANG_KEY = 'mtsm.lang';

export function preferredLanguage(): string {
  let stored: string | null = null;
  try {
    stored = localStorage.getItem(LANG_KEY);
  } catch {
    // storage blocked
  }
  const wanted = [stored, ...navigator.languages].filter((l): l is string => !!l);
  for (const w of wanted) {
    const base = w.toLowerCase().split('-')[0] ?? '';
    if (languages.includes(base)) return base;
  }
  return 'en';
}

export async function setLanguage(code: string, remember = false) {
  const load = LOADERS[code];
  dict = load ? { ...en, ...(await load()) } : en;
  rules = new Intl.PluralRules(code);
  document.documentElement.lang = code;
  lang.value = code;
  if (remember) {
    try {
      localStorage.setItem(LANG_KEY, code);
    } catch {
      // storage blocked
    }
  }
}

function fill(s: string, params?: Params): string {
  if (!params) return s;
  return s.replace(/\{(\w+)\}/g, (m, k: string) => (params[k] !== undefined ? String(params[k]) : m));
}

export function t(key: Key, params?: Params): string {
  return fill(dict[key] ?? en[key] ?? key, params);
}

/** A text with a count: `tn('devices.count', 3)` reads `devices.count_other` with {n} = 3. */
export function tn(base: PluralBase, n: number, params?: Params): string {
  const cat = rules.select(n);
  const d = dict as Record<string, string | undefined>;
  const e = en as Record<string, string | undefined>;
  const s = d[`${base}_${cat}`] ?? e[`${base}_${cat}`] ?? d[`${base}_other`] ?? e[`${base}_other`] ?? base;
  return fill(s, { n: num(n), ...params });
}

const formats = new Map<string, Intl.NumberFormat>();
/** A number in the language's form, with at most `digits` decimals. */
export function num(v: number, digits = 0, minDigits = 0): string {
  const k = `${lang.peek()}|${digits}|${minDigits}`;
  let f = formats.get(k);
  if (!f) {
    f = new Intl.NumberFormat(lang.peek(), { maximumFractionDigits: digits, minimumFractionDigits: minDigits });
    formats.set(k, f);
  }
  return f.format(v);
}
