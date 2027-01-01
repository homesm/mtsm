// Settings: the network credentials devices join, Matter, MQTT, Home Assistant, sign-in and
// API tokens, backup and restore.
import { useEffect, useState } from 'preact/hooks';
import { api, type ApiToken, type Credentials, type Settings, type SettingsPatch } from '../api';
import { confirm, Dialog } from '../components/dialog';
import { Icon } from '../components/icons';
import { errorText, toast } from '../components/toast';
import { ActionButton, CopyButton, Field, Loading, Notice, Secret, Section, Toggle } from '../components/ui';
import { dateTime } from '../format';
import { t } from '../i18n';
import { networks, onCredentials, openAccess, restartNeeded, signedOut, waitForRestart } from '../state';
import { NetworksSection } from './Networks';

type Save = (p: SettingsPatch) => Promise<void>;

function SaveBar({ dirty, onSave, onReset }: { dirty: boolean; onSave: () => Promise<void>; onReset: () => void }) {
  return (
    <div class="form-actions">
      <ActionButton variant="primary" icon="check" disabled={!dirty} action={onSave}>
        {t('action.save')}
      </ActionButton>
      {dirty && (
        <button type="button" class="btn btn-ghost" onClick={onReset}>
          {t('action.undo')}
        </button>
      )}
    </div>
  );
}

function same(a: unknown, b: unknown) {
  return JSON.stringify(a) === JSON.stringify(b);
}

// ---------------------------------------------------------------------------------------------

function NetworkSection({ settings, save }: { settings: Settings; save: Save }) {
  const [c, setC] = useState<Credentials | null>(null);
  const [ssid, setSsid] = useState('');
  const [pass, setPass] = useState('');
  const [dataset, setDataset] = useState('');
  const [br, setBr] = useState(settings.thread.border_router);
  const load = () => api.credentials().then(setC, (e) => toast.error(e));
  useEffect(() => {
    void load();
    return onCredentials(() => void load());
  }, []);
  useEffect(() => setBr(settings.thread.border_router), [settings.thread.border_router]);
  const datasetClean = dataset.replace(/\s+/g, '');
  const datasetBad = datasetClean !== '' && !/^([0-9a-f]{2})+$/i.test(datasetClean);
  return (
    <Section title={t('set.network')} icon="wifi" id="credentials">
      <p class="hint">{t('set.network_text')}</p>
      {!c ? (
        <Loading />
      ) : (
        <div class="split">
          <div class="subsection">
            <h3 class="h3">
              <Icon name="wifi" size={18} /> {t('set.wifi')}
            </h3>
            <p class="status-line">
              {c.wifi_ssid ? t('set.wifi_stored', { ssid: c.wifi_ssid }) : t('set.wifi_none')}
              {c.wifi_ssid && (
                <ActionButton
                  small
                  variant="ghost"
                  icon="trash"
                  action={async () => {
                    if (!(await confirm({ title: t('set.wifi_clear_title'), body: t('set.wifi_clear_text'), confirm: t('action.clear'), danger: true }))) return;
                    setC(await api.clearCredentials('wifi'));
                    toast.ok(t('set.cleared'));
                  }}
                >
                  {t('action.clear')}
                </ActionButton>
              )}
            </p>
            <Field label={t('net.wifi_ssid')}>
              {(id) => <input id={id} value={ssid} maxLength={32} autoComplete="off" spellcheck={false} placeholder={c.wifi_ssid ?? ''} onInput={(e) => setSsid(e.currentTarget.value)} />}
            </Field>
            <Field label={t('net.wifi_password')} hint={t('set.wifi_password_hint')}>
              {(id) => <Secret id={id} value={pass} onInput={setPass} autoComplete="new-password" />}
            </Field>
            <div class="form-actions">
              <ActionButton
                variant="primary"
                icon="check"
                disabled={!ssid.trim()}
                action={async () => {
                  setC(await api.setWifi(ssid.trim(), pass));
                  setSsid('');
                  setPass('');
                  toast.ok(t('set.saved'));
                }}
              >
                {t('set.wifi_save')}
              </ActionButton>
            </div>
          </div>
          <div class="subsection">
            <h3 class="h3">
              <Icon name="thread" size={18} /> {t('set.thread')}
            </h3>
            <p class="status-line">
              {c.thread_dataset_set ? t('set.thread_stored') : t('set.thread_none')}
              {c.thread_dataset_set && (
                <ActionButton
                  small
                  variant="ghost"
                  icon="trash"
                  action={async () => {
                    if (!(await confirm({ title: t('set.thread_clear_title'), body: t('set.thread_clear_text'), confirm: t('action.clear'), danger: true }))) return;
                    setC(await api.clearCredentials('thread'));
                    toast.ok(t('set.cleared'));
                  }}
                >
                  {t('action.clear')}
                </ActionButton>
              )}
            </p>
            <Field label={t('net.thread_dataset')} hint={t('net.thread_dataset_hint')} error={datasetBad ? t('net.thread_dataset_bad') : null}>
              {(id) => <textarea id={id} class="mono" rows={3} value={dataset} spellcheck={false} onInput={(e) => setDataset(e.currentTarget.value)} />}
            </Field>
            <div class="form-actions">
              <ActionButton
                variant="primary"
                icon="check"
                disabled={!datasetClean || datasetBad}
                action={async () => {
                  setC(await api.setThread(datasetClean));
                  setDataset('');
                  toast.ok(t('set.saved'));
                }}
              >
                {t('set.thread_save')}
              </ActionButton>
            </div>
            <Field label={t('set.border_router')} hint={t('set.border_router_hint')}>
              {(id) => <input id={id} value={br} placeholder="http://192.168.1.10:8081" spellcheck={false} autoComplete="off" onInput={(e) => setBr(e.currentTarget.value)} />}
            </Field>
            <div class="form-actions">
              {br !== settings.thread.border_router && (
                <ActionButton icon="check" action={() => save({ thread: { border_router: br.trim() } })}>
                  {t('action.save')}
                </ActionButton>
              )}
              <ActionButton
                icon="download"
                disabled={!settings.thread.border_router || br !== settings.thread.border_router}
                failure={t('set.thread_fetch_failed')}
                action={async () => {
                  setC(await api.fetchThread());
                  toast.ok(t('set.thread_fetched'));
                }}
              >
                {t('set.thread_fetch')}
              </ActionButton>
            </div>
          </div>
        </div>
      )}
    </Section>
  );
}

function MatterSection({ settings, save }: { settings: Settings; save: Save }) {
  const [m, setM] = useState(settings.matter);
  useEffect(() => setM(settings.matter), [settings.matter]);
  const dirty = !same(m, settings.matter);
  const countryBad = !/^[A-Za-z]{2}$/.test(m.country);
  const intervalBad = !(m.max_report_interval_s >= 10 && m.max_report_interval_s <= 3600);
  const labelBad = [...m.fabric_label].length > 32;
  return (
    <Section title={t('set.matter')} icon="chip" id="matter">
      <div class="form-grid">
        <Field label={t('set.fabric_label_default')} hint={t('set.fabric_label_default_hint')} error={labelBad ? t('set.fabric_label_long') : null}>
          {(id) => <input id={id} value={m.fabric_label} maxLength={32} onInput={(e) => setM({ ...m, fabric_label: e.currentTarget.value })} />}
        </Field>
        <Field label={t('set.country')} hint={t('set.country_hint')} error={countryBad ? t('set.country_bad') : null}>
          {(id) => (
            <input id={id} value={m.country} maxLength={2} class="mono input-short" autoCapitalize="characters" onInput={(e) => setM({ ...m, country: e.currentTarget.value.toUpperCase() })} />
          )}
        </Field>
        <Field label={t('set.max_report')} hint={t('set.max_report_hint')} error={intervalBad ? t('set.max_report_bad') : null}>
          {(id) => (
            <input id={id} type="number" min={10} max={3600} class="input-short" value={m.max_report_interval_s} onInput={(e) => setM({ ...m, max_report_interval_s: Number(e.currentTarget.value) })} />
          )}
        </Field>
      </div>
      <fieldset class="fieldset">
        <legend>{t('set.attestation')}</legend>
        <label class="radio">
          <input type="radio" name="attestation" checked={m.attestation === 'warn'} onChange={() => setM({ ...m, attestation: 'warn' })} />
          <span>
            <strong>{t('set.attestation_warn')}</strong>
            <span class="hint">{t('set.attestation_warn_hint')}</span>
          </span>
        </label>
        <label class="radio">
          <input type="radio" name="attestation" checked={m.attestation === 'strict'} onChange={() => setM({ ...m, attestation: 'strict' })} />
          <span>
            <strong>{t('set.attestation_strict')}</strong>
            <span class="hint">{t('set.attestation_strict_hint')}</span>
          </span>
        </label>
      </fieldset>
      <Toggle label={t('set.bluetooth')} hint={t('set.bluetooth_hint')} checked={m.bluetooth} onChange={(v) => setM({ ...m, bluetooth: v })} />
      <SaveBar
        dirty={dirty && !countryBad && !intervalBad && !labelBad}
        onReset={() => setM(settings.matter)}
        onSave={() =>
          save({
            matter: {
              fabric_label: m.fabric_label,
              country: m.country,
              attestation: m.attestation,
              max_report_interval_s: m.max_report_interval_s,
              bluetooth: m.bluetooth,
            },
          })
        }
      />
    </Section>
  );
}

function MqttSection({ settings, save }: { settings: Settings; save: Save }) {
  const [m, setM] = useState(settings.mqtt);
  useEffect(() => setM(settings.mqtt), [settings.mqtt]);
  const dirty = !same(m, settings.mqtt);
  const brokerBad = m.enabled && !/^[^\s:]+:\d{1,5}$/.test(m.broker.trim()) && !/^\[[0-9a-f:]+\]:\d{1,5}$/i.test(m.broker.trim());
  const topicBad = !m.base_topic.trim() || /[#+]/.test(m.base_topic);
  return (
    <Section title={t('set.mqtt')} icon="chat" id="mqtt">
      <p class="hint">{t('set.mqtt_text')}</p>
      <Toggle label={t('set.mqtt_enabled')} checked={m.enabled} onChange={(v) => setM({ ...m, enabled: v })} />
      <div class="form-grid">
        <Field label={t('set.mqtt_broker')} hint={t('set.mqtt_broker_hint')} error={brokerBad ? t('set.mqtt_broker_bad') : null}>
          {(id) => <input id={id} value={m.broker} spellcheck={false} autoComplete="off" onInput={(e) => setM({ ...m, broker: e.currentTarget.value })} />}
        </Field>
        <Field label={t('set.mqtt_user')}>{(id) => <input id={id} value={m.username} autoComplete="off" spellcheck={false} onInput={(e) => setM({ ...m, username: e.currentTarget.value })} />}</Field>
        <Field label={t('set.mqtt_password')} hint={m.password === '********' ? t('set.mqtt_password_kept') : undefined}>
          {(id) => <Secret id={id} value={m.password} onInput={(v) => setM({ ...m, password: v })} autoComplete="new-password" />}
        </Field>
        <Field label={t('set.mqtt_topic')} hint={t('set.mqtt_topic_hint')} error={topicBad ? t('set.mqtt_topic_bad') : null}>
          {(id) => <input id={id} value={m.base_topic} spellcheck={false} onInput={(e) => setM({ ...m, base_topic: e.currentTarget.value })} />}
        </Field>
        <Field label={t('set.mqtt_client_id')}>{(id) => <input id={id} value={m.client_id} spellcheck={false} onInput={(e) => setM({ ...m, client_id: e.currentTarget.value })} />}</Field>
      </div>
      <Toggle label={t('set.mqtt_discovery')} hint={t('set.mqtt_discovery_hint')} checked={m.discovery} onChange={(v) => setM({ ...m, discovery: v })} />
      {m.discovery && (
        <Field label={t('set.mqtt_discovery_prefix')}>
          {(id) => <input id={id} class="input-medium" value={m.discovery_prefix} spellcheck={false} onInput={(e) => setM({ ...m, discovery_prefix: e.currentTarget.value })} />}
        </Field>
      )}
      <Toggle label={t('set.mqtt_retain')} hint={t('set.mqtt_retain_hint')} checked={m.retain_state} onChange={(v) => setM({ ...m, retain_state: v })} />
      <SaveBar dirty={dirty && !brokerBad && !topicBad} onReset={() => setM(settings.mqtt)} onSave={() => save({ mqtt: { ...m, broker: m.broker.trim() } })} />
    </Section>
  );
}

function HomeAssistantSection({ settings, save }: { settings: Settings; save: Save }) {
  const on = settings.api.matter_server;
  // The primary network at /ws, every other one at /ws/<its id>.
  const nets = networks.value;
  const urls = nets.length
    ? nets.map((n) => ({ key: n.id, name: n.name, url: `ws://${location.host}/ws${n.primary ? '' : `/${n.id}`}` }))
    : [{ key: 'primary', name: '', url: `ws://${location.host}/ws` }];
  return (
    <Section title={t('set.ha')} icon="home" id="ha">
      <p>{urls.length > 1 ? t('set.ha_text_many') : t('set.ha_text')}</p>
      {urls.map((u) => (
        <div key={u.key} class="ha-url">
          {urls.length > 1 && <span class="small">{u.name}</span>}
          <div class="url-box">
            <code>{u.url}</code>
            <CopyButton text={u.url} />
          </div>
        </div>
      ))}
      <p class="hint">{t('set.ha_steps')}</p>
      <Toggle label={t('set.ha_enabled')} hint={on ? t('set.ha_on') : t('set.ha_off')} checked={on} onChange={(v) => void save({ api: { matter_server: v } }).catch((e) => toast.error(e))} />
    </Section>
  );
}

function TokenDialog({ onClose, onMade }: { onClose: () => void; onMade: () => void }) {
  const [name, setName] = useState('');
  const [made, setMade] = useState<{ name: string; token: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  return (
    <Dialog title={made ? t('tokens.made_title') : t('tokens.new')} onClose={onClose}>
      {made ? (
        <>
          <Notice kind="warn">{t('tokens.once')}</Notice>
          <div class="url-box">
            <code class="secret">{made.token}</code>
            <CopyButton text={made.token} />
          </div>
          <p class="hint">{t('tokens.use', { header: 'Authorization: Bearer …' })}</p>
          <div class="form-actions">
            <button type="button" class="btn btn-primary" onClick={onClose}>
              {t('action.done')}
            </button>
          </div>
        </>
      ) : (
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            if (!name.trim()) return;
            try {
              setMade(await api.createToken(name.trim()));
              onMade();
            } catch (err) {
              setError(errorText(err));
            }
          }}
        >
          <Field label={t('tokens.name')} hint={t('tokens.name_hint')} error={error}>
            {(id) => <input id={id} value={name} maxLength={60} autoFocus onInput={(e) => setName(e.currentTarget.value)} />}
          </Field>
          <div class="form-actions">
            <button type="submit" class="btn btn-primary" disabled={!name.trim()}>
              {t('tokens.create')}
            </button>
          </div>
        </form>
      )}
    </Dialog>
  );
}

function AccessSection() {
  const [tokens, setTokens] = useState<ApiToken[] | null>(null);
  const [making, setMaking] = useState(false);
  const [pw, setPw] = useState('');
  const [pw2, setPw2] = useState('');
  const load = () => api.tokens().then(setTokens, (e) => toast.error(e));
  useEffect(() => {
    void load();
  }, []);
  const short = pw.length > 0 && [...pw].length < 8;
  const mismatch = pw2.length > 0 && pw !== pw2;
  return (
    <Section title={t('set.access')} icon="key" id="access">
      <div class="split">
        <div class="subsection">
          <h3 class="h3">{t('tokens.title')}</h3>
          <p class="hint">{t('tokens.text')}</p>
          {!tokens ? (
            <Loading />
          ) : tokens.length === 0 ? (
            <p class="muted">{t('tokens.none')}</p>
          ) : (
            <ul class="list">
              {tokens.map((k) => (
                <li key={k.name} class="list-item">
                  <Icon name="key" />
                  <div class="list-main">
                    <strong>{k.name}</strong>
                    <span class="muted small">{t('tokens.created', { when: dateTime(k.created_ms) })}</span>
                  </div>
                  <ActionButton
                    small
                    variant="danger"
                    icon="trash"
                    aria-label={t('tokens.delete', { name: k.name })}
                    action={async () => {
                      if (!(await confirm({ title: t('tokens.delete', { name: k.name }), body: t('tokens.delete_text'), confirm: t('action.delete'), danger: true }))) return;
                      await api.deleteToken(k.name);
                      toast.ok(t('tokens.deleted'));
                      await load();
                    }}
                  />
                </li>
              ))}
            </ul>
          )}
          <div class="form-actions">
            <button type="button" class="btn" onClick={() => setMaking(true)}>
              <Icon name="plus" size={18} />
              <span>{t('tokens.new')}</span>
            </button>
          </div>
        </div>
        <form
          class="subsection"
          onSubmit={(e) => e.preventDefault()}
          aria-labelledby="pw-h"
        >
          <h3 class="h3" id="pw-h">
            {t('password.title')}
          </h3>
          {openAccess.value && <Notice kind="info">{t('password.open_access')}</Notice>}
          <input type="text" name="username" autoComplete="username" value="admin" class="sr-only" tabIndex={-1} aria-hidden="true" readOnly />
          <Field label={t('password.new')} error={short ? t('signin.password_short', { n: 8 }) : null}>
            {(id) => <Secret id={id} value={pw} onInput={setPw} autoComplete="new-password" />}
          </Field>
          <Field label={t('signin.password_again')} error={mismatch ? t('signin.password_mismatch') : null}>
            {(id) => <Secret id={id} value={pw2} onInput={setPw2} autoComplete="new-password" />}
          </Field>
          <p class="hint">{t('password.hint')}</p>
          <div class="form-actions">
            <ActionButton
              variant="primary"
              icon="check"
              disabled={!pw || short || pw !== pw2}
              action={async () => {
                await api.changePassword(pw);
                setPw('');
                setPw2('');
                toast.ok(t('password.changed'));
                // Changing the password ends every session, this one too.
                if (!openAccess.value) signedOut('password_changed');
              }}
            >
              {t('password.change')}
            </ActionButton>
          </div>
        </form>
      </div>
      {making && <TokenDialog onClose={() => setMaking(false)} onMade={() => void load()} />}
    </Section>
  );
}

function BackupSection() {
  const [file, setFile] = useState<File | null>(null);
  const [key, setKey] = useState(0);
  return (
    <Section title={t('set.backup')} icon="archive" id="backup">
      <div class="split">
        <div class="subsection">
          <h3 class="h3">{t('backup.download_title')}</h3>
          <p class="hint">{t('backup.download_text')}</p>
          <div class="form-actions">
            <a class="btn" href={api.backupUrl} download>
              <Icon name="download" size={18} />
              <span>{t('backup.download')}</span>
            </a>
          </div>
        </div>
        <div class="subsection">
          <h3 class="h3">{t('backup.restore_title')}</h3>
          <p class="hint">{t('backup.restore_text')}</p>
          <Field label={t('backup.file')}>
            {(id) => <input key={key} id={id} type="file" accept=".sqlite,.db,application/vnd.sqlite3,application/octet-stream" onChange={(e) => setFile(e.currentTarget.files?.[0] ?? null)} />}
          </Field>
          <div class="form-actions">
            <ActionButton
              variant="danger"
              icon="upload"
              disabled={!file}
              failure={t('backup.restore_failed')}
              action={async () => {
                if (!file) return;
                const ok = await confirm({
                  title: t('backup.confirm_title'),
                  body: t('backup.confirm_text', { file: file.name }),
                  confirm: t('backup.restore'),
                  danger: true,
                });
                if (!ok) return;
                await api.restore(await file.arrayBuffer());
                setFile(null);
                setKey(key + 1);
                await waitForRestart();
              }}
            >
              {t('backup.restore')}
            </ActionButton>
          </div>
        </div>
      </div>
    </Section>
  );
}

const SECTIONS = [
  { id: 'networks', key: 'networks.title' },
  { id: 'credentials', key: 'set.network' },
  { id: 'matter', key: 'set.matter' },
  { id: 'mqtt', key: 'set.mqtt' },
  { id: 'ha', key: 'set.ha' },
  { id: 'access', key: 'set.access' },
  { id: 'backup', key: 'set.backup' },
] as const;

export function SettingsPage() {
  const [settings, setSettings] = useState<Settings | null>(null);
  const [error, setError] = useState<string | null>(null);
  const load = async () => {
    try {
      setSettings(await api.settings());
      setError(null);
    } catch (e) {
      setError(errorText(e));
    }
  };
  useEffect(() => {
    document.title = `${t('nav.settings')} · mtsm`;
    void load();
  }, []);
  const save: Save = async (p) => {
    const r = await api.saveSettings(p);
    if (r.restart_required) restartNeeded.value = true;
    toast.ok(r.restart_required ? t('set.saved_restart') : t('set.saved'));
    await load();
  };
  return (
    <div class="page">
      <header class="page-head">
        <h1>{t('set.title')}</h1>
      </header>
      <nav class="jump" aria-label={t('set.sections')}>
        {SECTIONS.map((s) => (
          <button key={s.id} type="button" class="chip chip-btn" onClick={() => document.getElementById(s.id)?.scrollIntoView({ behavior: 'smooth', block: 'start' })}>
            {t(s.key)}
          </button>
        ))}
      </nav>
      {error && (
        <Notice kind="error" title={t('set.load_failed')}>
          <p>{error}</p>
          <p>
            <ActionButton small icon="refresh" action={load}>
              {t('action.retry')}
            </ActionButton>
          </p>
        </Notice>
      )}
      {!settings && !error && <Loading />}
      {settings && (
        <div class="stack">
          <NetworksSection />
          <NetworkSection settings={settings} save={save} />
          <MatterSection settings={settings} save={save} />
          <MqttSection settings={settings} save={save} />
          <HomeAssistantSection settings={settings} save={save} />
          <AccessSection />
          <BackupSection />
          {restartNeeded.value && (
            <Notice kind="info" title={t('banner.restart')}>
              <p>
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
              </p>
            </Notice>
          )}
        </div>
      )}
    </div>
  );
}
