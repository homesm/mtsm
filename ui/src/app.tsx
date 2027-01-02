// The app: the sign-in gate, then the shell (top bar, navigation, the page, toasts, dialogs).
import { useEffect, useRef } from 'preact/hooks';
import { api } from './api';
import { ConfirmHost } from './components/dialog';
import { Icon, Logo, type IconName } from './components/icons';
import { lazy } from './components/lazy';
import { Toasts } from './components/toast';
import { ActionButton, Spinner } from './components/ui';
import { lang, t, type Key } from './i18n';
import { Devices } from './pages/Devices';
import { DevicePage } from './pages/Device';
import { SignIn } from './pages/SignIn';
import { href, route, type Route } from './router';
import { checkSession, gate, openAccess, restartNeeded, restarting, signedOut, socket, waitForRestart } from './state';
import { nextTheme, setTheme, theme } from './theme';

const AddDevice = lazy(() => import('./pages/AddDevice').then((m) => m.AddDevice));
const SettingsPage = lazy(() => import('./pages/Settings').then((m) => m.SettingsPage));
const SystemPage = lazy(() => import('./pages/System').then((m) => m.SystemPage));

const NAV: { page: Route['page']; path: string; icon: IconName; label: Key }[] = [
  { page: 'devices', path: '/', icon: 'devices', label: 'nav.devices' },
  { page: 'add', path: '/add', icon: 'plus', label: 'nav.add' },
  { page: 'settings', path: '/settings', icon: 'sliders', label: 'nav.settings' },
  { page: 'system', path: '/system', icon: 'pulse', label: 'nav.system' },
];

export function App() {
  // Reading the language re-renders everything when it changes.
  void lang.value;
  switch (gate.value) {
    case 'loading':
      return (
        <div class="splash">
          <Logo size={48} />
          <Spinner label={t('common.loading')} />
        </div>
      );
    case 'unreachable':
      return (
        <div class="gate">
          <div class="card gate-card">
            <Logo size={40} />
            <h1>{t('gate.unreachable')}</h1>
            <p>{t('gate.unreachable_text')}</p>
            <ActionButton variant="primary" icon="refresh" action={checkSession}>
              {t('action.retry')}
            </ActionButton>
          </div>
        </div>
      );
    case 'setup':
    case 'sign_in':
      return (
        <>
          <SignIn setup={gate.value === 'setup'} />
          <Toasts />
        </>
      );
    case 'ready':
      return <Shell />;
  }
}

function Page({ r }: { r: Route }) {
  switch (r.page) {
    case 'devices':
      return <Devices />;
    case 'add':
      return <AddDevice />;
    case 'node':
      return <DevicePage id={r.id} ep={r.ep} />;
    case 'settings':
      return <SettingsPage />;
    case 'system':
      return <SystemPage />;
    case 'missing':
      return (
        <div class="page">
          <h1 tabIndex={-1}>{t('missing.title')}</h1>
          <p>
            <a href={href('/')}>{t('missing.back')}</a>
          </p>
        </div>
      );
  }
}

function ThemeButton() {
  const cur = theme.value;
  const icon: IconName = cur === 'light' ? 'sun' : cur === 'dark' ? 'moon' : 'monitor';
  const name = t(`theme.${cur}`);
  return (
    <button type="button" class="icon-btn" title={t('theme.label', { theme: name })} aria-label={t('theme.label', { theme: name })} onClick={() => setTheme(nextTheme(cur))}>
      <Icon name={icon} />
    </button>
  );
}

async function signOut() {
  try {
    await api.signOut();
  } catch {
    // signed out here anyway
  }
  signedOut();
}

function Shell() {
  const r = route.value;
  const main = useRef<HTMLElement>(null);
  const first = useRef(true);
  useEffect(() => {
    if (first.current) {
      first.current = false;
      return;
    }
    // A new page: start at its top, and tell screen readers by moving the focus to its title.
    window.scrollTo(0, 0);
    const h = main.current?.querySelector('h1');
    if (h) {
      h.setAttribute('tabindex', '-1');
      h.focus({ preventScroll: true });
    }
  }, [r]);
  const page = r.page === 'node' ? 'devices' : r.page;
  return (
    <div class="shell">
      <button type="button" class="skip" onClick={() => main.current?.focus()}>
        {t('nav.skip')}
      </button>
      <header class="topbar">
        <div class="topbar-in">
          <a class="brand" href={href('/')} aria-label={t('nav.home')}>
            <Logo />
            <span>mtsm</span>
          </a>
          <nav class="nav" aria-label={t('nav.main')}>
            {NAV.map((n) => (
              <a key={n.page} href={href(n.path)} class="nav-link" aria-current={page === n.page ? 'page' : undefined}>
                <Icon name={n.icon} size={18} />
                <span>{t(n.label)}</span>
              </a>
            ))}
          </nav>
          <div class="topbar-actions">
            <ThemeButton />
            {!openAccess.value && (
              <button type="button" class="icon-btn" title={t('nav.sign_out')} aria-label={t('nav.sign_out')} onClick={signOut}>
                <Icon name="signout" />
              </button>
            )}
          </div>
        </div>
      </header>
      {socket.value === 'closed' && (
        <div class="banner banner-warn" role="status">
          <Spinner size={14} />
          <span>{t('banner.reconnecting')}</span>
        </div>
      )}
      {restartNeeded.value && (
        <div class="banner banner-info" role="status">
          <Icon name="info" size={18} />
          <span>{t('banner.restart')}</span>
          <ActionButton
            small
            variant="primary"
            icon="refresh"
            action={async () => {
              await api.restart();
              await waitForRestart();
            }}
          >
            {t('action.restart_now')}
          </ActionButton>
        </div>
      )}
      <main id="main" ref={main} tabIndex={-1}>
        <Page r={r} />
      </main>
      <nav class="bottom-nav" aria-label={t('nav.main')}>
        {NAV.map((n) => (
          <a key={n.page} href={href(n.path)} class="bottom-link" aria-current={page === n.page ? 'page' : undefined}>
            <Icon name={n.icon} size={22} />
            <span>{t(n.label)}</span>
          </a>
        ))}
      </nav>
      <Toasts />
      <ConfirmHost />
      {restarting.value && (
        <div class="overlay" role="alertdialog" aria-modal="true" aria-labelledby="restart-title">
          <div class="card overlay-card">
            <Spinner size={28} />
            <h2 id="restart-title">{t('restart.title')}</h2>
            <p>{t('restart.text')}</p>
          </div>
        </div>
      )}
    </div>
  );
}

