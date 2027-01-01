// A page loaded when it is first shown (its own chunk), with a loading state and a way out
// when it cannot be read (mtsm was updated, or the network failed).
import type { ComponentType } from 'preact';
import { useEffect, useState } from 'preact/hooks';
import { t } from '../i18n';
import { Loading, Notice } from './ui';

export function lazy<P extends object>(load: () => Promise<ComponentType<P>>): ComponentType<P> {
  let C: ComponentType<P> | null = null;
  let pending: Promise<ComponentType<P>> | null = null;
  return function Lazy(props: P) {
    const [, setLoaded] = useState(0);
    const [failed, setFailed] = useState(false);
    useEffect(() => {
      if (C) return;
      let alive = true;
      pending ??= load();
      pending.then(
        (c) => {
          C = c;
          if (alive) setLoaded((x) => x + 1);
        },
        () => {
          pending = null;
          if (alive) setFailed(true);
        },
      );
      return () => {
        alive = false;
      };
    }, []);
    if (C) return <C {...props} />;
    if (failed) {
      return (
        <Notice kind="error" title={t('error.load_page')}>
          <p>
            <button type="button" class="btn btn-sm" onClick={() => location.reload()}>
              {t('action.reload')}
            </button>
          </p>
        </Notice>
      );
    }
    return <Loading />;
  };
}
