// Small building blocks: buttons that run an action, switches, sliders, fields, badges,
// empty and loading states.
import type { ComponentChildren, JSX } from 'preact';
import { useEffect, useRef, useState } from 'preact/hooks';
import type { NodeSummary } from '../api';
import { t } from '../i18n';
import { Icon, type IconName } from './icons';
import { toast } from './toast';

export function Spinner({ label, size = 18 }: { label?: string; size?: number }) {
  return <span class="spinner" style={{ width: size, height: size }} role={label ? 'status' : undefined} aria-label={label} />;
}

type ButtonProps = Omit<JSX.HTMLAttributes<HTMLButtonElement>, 'onClick' | 'icon'> & {
  /** Runs on click; while it runs the button waits, and a failure is shown as a toast. */
  action: () => Promise<unknown> | void;
  icon?: IconName;
  children?: ComponentChildren;
  variant?: 'primary' | 'danger' | 'ghost' | 'plain';
  small?: boolean;
  /** What a failure's toast starts with. */
  failure?: string;
  disabled?: boolean;
};

export function ActionButton({ action, icon, children, variant, small, failure, disabled, class: cls, ...rest }: ButtonProps) {
  const [busy, setBusy] = useState(false);
  const alive = useRef(true);
  useEffect(
    () => () => {
      alive.current = false;
    },
    [],
  );
  const classes = ['btn', variant && variant !== 'plain' ? `btn-${variant}` : '', small ? 'btn-sm' : '', cls ?? ''].filter(Boolean).join(' ');
  return (
    <button
      type="button"
      {...rest}
      class={classes}
      disabled={disabled || busy}
      aria-busy={busy}
      onClick={async () => {
        setBusy(true);
        try {
          await action();
        } catch (e) {
          toast.error(e, failure);
        } finally {
          if (alive.current) setBusy(false);
        }
      }}
    >
      {busy ? <Spinner size={16} /> : icon && <Icon name={icon} size={small ? 16 : 18} />}
      {children && <span>{children}</span>}
    </button>
  );
}

export function Switch({
  checked,
  onChange,
  label,
  disabled,
  busy,
  id,
}: {
  checked: boolean | null;
  onChange: (v: boolean) => void;
  /** The switch's accessible name. */
  label: string;
  disabled?: boolean;
  busy?: boolean;
  id?: string;
}) {
  return (
    <button
      type="button"
      role="switch"
      id={id}
      class={`switch${checked ? ' on' : ''}${checked === null ? ' unknown' : ''}${busy ? ' busy' : ''}`}
      aria-checked={checked === null ? 'mixed' : checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
    >
      <span class="switch-knob" />
    </button>
  );
}

/** A labelled switch row, for settings. */
export function Toggle({ label, hint, checked, onChange, disabled }: { label: string; hint?: string; checked: boolean; onChange: (v: boolean) => void; disabled?: boolean }) {
  const id = useId('tg');
  return (
    <div class="toggle-row">
      <div>
        <label for={id} class="toggle-label">
          {label}
        </label>
        {hint && <p class="hint">{hint}</p>}
      </div>
      <Switch id={id} checked={checked} onChange={onChange} label={label} disabled={disabled} />
    </div>
  );
}

let ids = 0;
export function useId(prefix = 'id'): string {
  const [id] = useState(() => `${prefix}-${++ids}`);
  return id;
}

/** A slider that shows the value while it is dragged and sends it when it is let go. */
export function Range({
  label,
  value,
  min,
  max,
  step = 1,
  format,
  onCommit,
  disabled,
  class: cls,
}: {
  label: string;
  value: number | null;
  min: number;
  max: number;
  step?: number;
  format: (v: number) => string;
  onCommit: (v: number) => Promise<unknown> | void;
  disabled?: boolean;
  class?: string;
}) {
  const id = useId('rg');
  const [local, setLocal] = useState<number | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout>>();
  // A new value from the device ends what the person was showing.
  useEffect(() => {
    setLocal(null);
  }, [value]);
  useEffect(() => () => clearTimeout(timer.current), []);
  const shown = local ?? value ?? min;
  return (
    <div class={`range ${cls ?? ''}`}>
      <div class="range-head">
        <label for={id}>{label}</label>
        <output for={id}>{value === null && local === null ? '—' : format(shown)}</output>
      </div>
      <input
        id={id}
        type="range"
        min={min}
        max={max}
        step={step}
        value={shown}
        disabled={disabled}
        aria-valuetext={format(shown)}
        style={{ '--fill': `${((shown - min) / (max - min || 1)) * 100}%` }}
        onInput={(e) => setLocal(Number(e.currentTarget.value))}
        onChange={async (e) => {
          const v = Number(e.currentTarget.value);
          setLocal(v);
          clearTimeout(timer.current);
          try {
            await onCommit(v);
          } catch (err) {
            setLocal(null);
            toast.error(err);
            return;
          }
          // Without a report from the device, show its own value again after a while.
          timer.current = setTimeout(() => setLocal(null), 5000);
        }}
      />
    </div>
  );
}

export function Field({ label, hint, children, error }: { label: string; hint?: ComponentChildren; children: (id: string) => ComponentChildren; error?: string | null }) {
  const id = useId('f');
  return (
    <div class={`field${error ? ' has-error' : ''}`}>
      <label for={id}>{label}</label>
      {children(id)}
      {error ? (
        <p class="field-error" role="alert">
          {error}
        </p>
      ) : (
        hint && <p class="hint">{hint}</p>
      )}
    </div>
  );
}

export function Availability({ node }: { node: NodeSummary }) {
  if (node.available) return <span class="badge badge-ok">{t('state.online')}</span>;
  if (node.state === 'connecting' || node.state === 'subscribing') return <span class="badge badge-info">{t('state.connecting')}</span>;
  return <span class="badge badge-off">{t('state.offline')}</span>;
}

export function Empty({ icon, title, children }: { icon: IconName; title: string; children?: ComponentChildren }) {
  return (
    <div class="empty">
      <div class="empty-icon">
        <Icon name={icon} size={32} />
      </div>
      <h2>{title}</h2>
      {children}
    </div>
  );
}

export function Loading({ label }: { label?: string }) {
  return (
    <div class="loading">
      <Spinner size={22} />
      <span>{label ?? t('common.loading')}</span>
    </div>
  );
}

export function Notice({ kind = 'info', title, children, icon }: { kind?: 'info' | 'warn' | 'error' | 'ok'; title?: string; children?: ComponentChildren; icon?: IconName }) {
  return (
    <div class={`notice notice-${kind}`} role={kind === 'error' ? 'alert' : undefined}>
      <Icon name={icon ?? (kind === 'info' ? 'info' : kind === 'ok' ? 'check' : 'warn')} />
      <div>
        {title && <strong>{title}</strong>}
        {children}
      </div>
    </div>
  );
}

export function CopyButton({ text, label }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      class="btn btn-sm btn-ghost"
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          setDone(true);
          setTimeout(() => setDone(false), 1500);
        } catch {
          toast.info(t('copy.failed'));
        }
      }}
    >
      <Icon name={done ? 'check' : 'copy'} size={16} />
      <span>{done ? t('copy.done') : (label ?? t('copy.copy'))}</span>
    </button>
  );
}

/** A section of a page: a card with a title. */
export function Section({ title, icon, children, actions, id }: { title: string; icon?: IconName; children: ComponentChildren; actions?: ComponentChildren; id?: string }) {
  return (
    <section class="card section" id={id} aria-labelledby={id ? `${id}-h` : undefined}>
      <header class="section-head">
        <h2 id={id ? `${id}-h` : undefined}>
          {icon && <Icon name={icon} />}
          {title}
        </h2>
        {actions && <div class="section-actions">{actions}</div>}
      </header>
      {children}
    </section>
  );
}

/** A secret field with a button that shows it. */
export function Secret({ id, value, onInput, placeholder, autoComplete = 'off' }: { id: string; value: string; onInput: (v: string) => void; placeholder?: string; autoComplete?: string }) {
  const [shown, setShown] = useState(false);
  return (
    <div class="input-group">
      <input id={id} type={shown ? 'text' : 'password'} value={value} placeholder={placeholder} autoComplete={autoComplete} spellcheck={false} onInput={(e) => onInput(e.currentTarget.value)} />
      <button type="button" class="icon-btn" aria-label={shown ? t('action.hide') : t('action.show')} aria-pressed={shown} onClick={() => setShown(!shown)}>
        <Icon name="eye" size={18} />
      </button>
    </div>
  );
}

/** Now, again every `ms` milliseconds: for times shown as "… ago" and countdowns. */
export function useNow(ms = 5000): number {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const i = setInterval(() => setNow(Date.now()), ms);
    return () => clearInterval(i);
  }, [ms]);
  return now;
}
