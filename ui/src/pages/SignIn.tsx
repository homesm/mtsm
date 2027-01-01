// Signing in: on the first run, setting the administrator password with the setup code;
// afterwards, the password.
import { useState } from 'preact/hooks';
import { api } from '../api';
import { Logo } from '../components/icons';
import { errorText } from '../components/toast';
import { Field, Notice, Secret, Spinner } from '../components/ui';
import { t } from '../i18n';
import { signedIn, signInNote } from '../state';

const MIN_PASSWORD = 8;

export function SignIn({ setup }: { setup: boolean }) {
  const [code, setCode] = useState('');
  const [password, setPassword] = useState('');
  const [again, setAgain] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [touched, setTouched] = useState(false);

  const tooShort = setup && password.length > 0 && [...password].length < MIN_PASSWORD;
  const mismatch = setup && again.length > 0 && again !== password;

  const submit = async (e: Event) => {
    e.preventDefault();
    setTouched(true);
    setError(null);
    if (setup && (!code.trim() || [...password].length < MIN_PASSWORD || password !== again)) return;
    if (!password) return;
    setBusy(true);
    try {
      const r = setup ? await api.setup(code.trim(), password) : await api.signIn(password);
      signedIn(r.csrf);
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const note = signInNote.value;
  return (
    <div class="gate">
      <form class="card gate-card" onSubmit={submit} noValidate>
        <div class="gate-brand">
          <Logo size={44} />
          <div>
            <div class="gate-name">mtsm</div>
            <div class="gate-tag">{t('app.tagline')}</div>
          </div>
        </div>
        <h1>{setup ? t('signin.setup_title') : t('signin.title')}</h1>
        {note && !setup && <Notice kind="info">{note === 'password_changed' ? t('signin.note_password') : t('signin.note_session')}</Notice>}
        {setup && (
          <>
            <p>{t('signin.setup_text')}</p>
            <Field label={t('signin.code')} hint={t('signin.code_hint')} error={touched && !code.trim() ? t('signin.code_missing') : null}>
              {(id) => (
                <input
                  id={id}
                  value={code}
                  autoComplete="one-time-code"
                  autoCapitalize="characters"
                  spellcheck={false}
                  class="mono"
                  onInput={(e) => setCode(e.currentTarget.value.toUpperCase())}
                  required
                />
              )}
            </Field>
          </>
        )}
        {/* For password managers: the account this password belongs to. */}
        <input type="text" name="username" autoComplete="username" value="admin" class="sr-only" tabIndex={-1} aria-hidden="true" readOnly />
        <Field
          label={setup ? t('signin.new_password') : t('signin.password')}
          hint={setup ? t('signin.password_hint', { n: MIN_PASSWORD }) : undefined}
          error={tooShort && touched ? t('signin.password_short', { n: MIN_PASSWORD }) : null}
        >
          {(id) => <Secret id={id} value={password} onInput={setPassword} autoComplete={setup ? 'new-password' : 'current-password'} />}
        </Field>
        {setup && (
          <Field label={t('signin.password_again')} error={mismatch ? t('signin.password_mismatch') : null}>
            {(id) => <Secret id={id} value={again} onInput={setAgain} autoComplete="new-password" />}
          </Field>
        )}
        {error && (
          <p class="field-error" role="alert">
            {error}
          </p>
        )}
        <button type="submit" class="btn btn-primary btn-block" disabled={busy}>
          {busy && <Spinner size={16} />}
          <span>{setup ? t('signin.setup_submit') : t('signin.submit')}</span>
        </button>
      </form>
    </div>
  );
}
