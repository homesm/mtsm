// Modal dialogs on the browser's own <dialog>: it keeps the focus inside, closes on Escape and
// gives the focus back. `confirm()` asks before something that cannot be undone.
import { signal } from '@preact/signals';
import type { ComponentChildren } from 'preact';
import { useEffect, useRef } from 'preact/hooks';
import { t } from '../i18n';
import { Icon } from './icons';

export function Dialog({
  title,
  onClose,
  children,
  wide,
  footer,
}: {
  title: string;
  onClose: () => void;
  children: ComponentChildren;
  wide?: boolean;
  footer?: ComponentChildren;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current;
    if (d && !d.open) d.showModal();
    return () => d?.close();
  }, []);
  return (
    <dialog
      ref={ref}
      class={wide ? 'dialog dialog-wide' : 'dialog'}
      aria-labelledby="dialog-title"
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onClick={(e) => {
        // A click on the backdrop (the dialog element itself, outside its box) closes it.
        if (e.target === ref.current) onClose();
      }}
    >
      <div class="dialog-box">
        <header class="dialog-head">
          <h2 id="dialog-title">{title}</h2>
          <button type="button" class="icon-btn" aria-label={t('action.close')} onClick={onClose}>
            <Icon name="x" />
          </button>
        </header>
        <div class="dialog-body">{children}</div>
        {footer && <footer class="dialog-foot">{footer}</footer>}
      </div>
    </dialog>
  );
}

interface Ask {
  title: string;
  body?: ComponentChildren;
  confirm: string;
  danger?: boolean;
  resolve: (ok: boolean) => void;
}

const asking = signal<Ask | null>(null);

/** Asks the person to confirm; resolves true when they do. */
export function confirm(o: Omit<Ask, 'resolve'>): Promise<boolean> {
  asking.value?.resolve(false);
  return new Promise((resolve) => {
    asking.value = { ...o, resolve };
  });
}

export function ConfirmHost() {
  const a = asking.value;
  if (!a) return null;
  const done = (ok: boolean) => {
    asking.value = null;
    a.resolve(ok);
  };
  return (
    <Dialog
      title={a.title}
      onClose={() => done(false)}
      footer={
        <>
          <button type="button" class="btn" onClick={() => done(false)}>
            {t('action.cancel')}
          </button>
          <button type="button" class={a.danger ? 'btn btn-danger' : 'btn btn-primary'} onClick={() => done(true)} autoFocus>
            {a.confirm}
          </button>
        </>
      }
    >
      {typeof a.body === 'string' ? <p>{a.body}</p> : a.body}
    </Dialog>
  );
}
