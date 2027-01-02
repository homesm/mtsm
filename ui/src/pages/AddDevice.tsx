// Adding a device: its setup code, a name, how to reach it; the progress as mtsm commissions
// it; and the devices in pairing mode mtsm sees on the network, as a hint.
import { useEffect, useState } from 'preact/hooks';
import { api, ApiError, type Credentials, type Discovered } from '../api';
import { Icon } from '../components/icons';
import { errorText, toast } from '../components/toast';
import { ActionButton, Field, Notice, Section, Secret, Spinner, Toggle } from '../components/ui';
import { hex } from '../format';
import { t, type Key } from '../i18n';
import { navigate } from '../router';
import { commissioningStep, networks, updateNode } from '../state';

const STEPS: { step: string; key: Key }[] = [
  { step: 'connecting', key: 'step.connecting' },
  { step: 'reading_device', key: 'step.reading_device' },
  { step: 'arming_fail_safe', key: 'step.arming_fail_safe' },
  { step: 'regulatory', key: 'step.regulatory' },
  { step: 'attestation', key: 'step.attestation' },
  { step: 'certificates', key: 'step.certificates' },
  { step: 'network', key: 'step.network' },
  { step: 'finding_on_network', key: 'step.finding_on_network' },
  { step: 'operational', key: 'step.operational' },
  { step: 'completing', key: 'step.completing' },
  { step: 'done', key: 'step.done' },
];

// The manual code's last digit is a Verhoeff check digit.
const VD = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
  [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
  [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
  [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
  [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
  [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
  [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
  [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
  [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];
const VP = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
  [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
  [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
  [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
  [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
  [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
  [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];
function verhoeffOk(digits: string): boolean {
  let c = 0;
  [...digits].reverse().forEach((ch, i) => {
    c = VD[c]?.[VP[i % 8]?.[Number(ch)] ?? 0] ?? 0;
  });
  return c === 0;
}

type Parsed = { code: string; kind: 'qr' | 'manual' } | { error: Key } | null;

/** The setup code as typed: a QR payload (MT:…) or an 11 or 21 digit manual code, with or
 * without dashes and spaces. */
export function parseCode(raw: string): Parsed {
  const s = raw.trim();
  if (!s) return null;
  if (/^mt:/i.test(s)) {
    const code = `MT:${s.slice(3).replace(/\s+/g, '').toUpperCase()}`;
    return /^MT:[0-9A-Z.-]{19,}$/.test(code) ? { code, kind: 'qr' } : { error: 'add.code_bad_qr' };
  }
  const d = s.replace(/[\s-]/g, '');
  if (!/^\d+$/.test(d)) return { error: 'add.code_bad' };
  if (d.length !== 11 && d.length !== 21) return { error: 'add.code_length' };
  if (!verhoeffOk(d)) return { error: 'add.code_check' };
  return { code: d, kind: 'manual' };
}

type NetChoice = 'stored' | 'wifi' | 'thread';

function Progress({ step }: { step: string | null }) {
  const at = STEPS.findIndex((s) => s.step === step);
  return (
    <ol class="steps" aria-live="polite">
      {at < 0 && (
        <li class="step current">
          <Spinner size={16} />
          <span>{t('step.looking')}</span>
        </li>
      )}
      {STEPS.slice(0, -1).map((s, i) => {
        const state = i < at ? 'done' : i === at ? 'current' : 'todo';
        return (
          <li key={s.step} class={`step ${state}`} aria-current={state === 'current' ? 'step' : undefined}>
            {state === 'done' ? <Icon name="check" size={16} /> : state === 'current' ? <Spinner size={16} /> : <span class="step-dot" />}
            <span>{t(s.key)}</span>
          </li>
        );
      })}
    </ol>
  );
}

function Discover() {
  const [list, setList] = useState<Discovered[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const load = async () => {
    setError(null);
    setList(null);
    try {
      setList(await api.discover());
    } catch (e) {
      setError(errorText(e));
      setList([]);
    }
  };
  useEffect(() => {
    void load();
  }, []);
  return (
    <Section
      title={t('add.discover_title')}
      icon="network"
      actions={
        <ActionButton small variant="ghost" icon="refresh" action={load} disabled={list === null}>
          {t('action.refresh')}
        </ActionButton>
      }
    >
      <p class="hint">{t('add.discover_text')}</p>
      {list === null && (
        <div class="loading">
          <Spinner size={16} />
          <span>{t('add.discover_looking')}</span>
        </div>
      )}
      {error && <Notice kind="error">{error}</Notice>}
      {list && !error && list.length === 0 && <p class="muted">{t('add.discover_none')}</p>}
      {list && list.length > 0 && (
        <ul class="list">
          {list.map((d) => (
            <li key={d.instance_name} class="list-item">
              <Icon name="chip" />
              <div class="list-main">
                <strong>{d.device_name || t('add.discover_device', { vendor: hex(d.vendor_id), product: hex(d.product_id) })}</strong>
                <span class="muted small">
                  {t('add.discover_ids', { vendor: hex(d.vendor_id), product: hex(d.product_id), discriminator: d.long_discriminator ?? '—' })}
                  {d.commissioning_mode === 2 ? ` · ${t('add.discover_shared')}` : ''}
                </span>
                {d.addresses.length > 0 && <span class="mono small muted">{d.addresses.join(', ')}</span>}
              </div>
            </li>
          ))}
        </ul>
      )}
    </Section>
  );
}

export function AddDevice() {
  const [raw, setRaw] = useState('');
  const [name, setName] = useState('');
  const [networkOnly, setNetworkOnly] = useState(false);
  const [net, setNet] = useState<NetChoice>('stored');
  const [ssid, setSsid] = useState('');
  const [wifiPassword, setWifiPassword] = useState('');
  const [dataset, setDataset] = useState('');
  const [creds, setCreds] = useState<Credentials | null>(null);
  const nets = networks.value;
  const [netId, setNetId] = useState<string | null>(null);
  const target = nets.find((n) => n.id === netId) ?? nets.find((n) => n.primary) ?? nets[0];
  const [touched, setTouched] = useState(false);
  const [running, setRunning] = useState(false);
  const [failure, setFailure] = useState<{ text: string; code?: number } | null>(null);

  useEffect(() => {
    document.title = `${t('add.title')} · mtsm`;
    api.credentials().then(setCreds, () => {});
  }, []);

  const parsed = parseCode(raw);
  const codeError = parsed && 'error' in parsed ? t(parsed.error) : touched && !parsed ? t('add.code_missing') : null;
  const datasetBad = net === 'thread' && dataset.trim() !== '' && !/^([0-9a-f]{2})+$/i.test(dataset.replace(/\s+/g, ''));

  const start = async (e?: Event) => {
    e?.preventDefault();
    setTouched(true);
    if (!parsed || 'error' in parsed) return;
    if (net === 'wifi' && !ssid.trim()) return;
    if (net === 'thread' && (!dataset.trim() || datasetBad)) return;
    setFailure(null);
    setRunning(true);
    commissioningStep.value = null;
    try {
      const n = await api.commission({
        code: parsed.code,
        name: name.trim() || undefined,
        network_only: networkOnly || undefined,
        network: nets.length > 1 ? target?.id : undefined,
        ...(net === 'wifi' ? { wifi_ssid: ssid.trim(), wifi_password: wifiPassword } : {}),
        ...(net === 'thread' ? { thread_dataset: dataset.replace(/\s+/g, '') } : {}),
      });
      updateNode(n);
      toast.ok(t('add.done', { name: n.name ?? String(n.node_id) }));
      navigate(`/nodes/${encodeURIComponent(String(n.node_id))}`);
    } catch (err) {
      setFailure({ text: errorText(err), code: err instanceof ApiError ? err.code : undefined });
      setRunning(false);
    } finally {
      commissioningStep.value = null;
    }
  };

  if (running) {
    return (
      <div class="page page-narrow">
        <header class="page-head">
          <h1>{t('add.progress_title')}</h1>
        </header>
        <div class="card section">
          <p>{t('add.progress_text')}</p>
          <Progress step={commissioningStep.value} />
        </div>
      </div>
    );
  }

  const storedText = creds
    ? [creds.wifi_ssid ? t('add.net_stored_wifi', { ssid: creds.wifi_ssid }) : null, creds.thread_dataset_set ? t('add.net_stored_thread') : null].filter(Boolean).join(' · ') ||
      t('add.net_stored_none')
    : '…';

  return (
    <div class="page page-narrow">
      <header class="page-head">
        <h1>{t('add.title')}</h1>
      </header>
      {failure && (
        <Notice kind="error" title={t('add.failed')}>
          <p>{failure.text}</p>
          <p class="small">{failure.code === 3 ? t('add.failed_unreachable') : t('add.failed_hint')}</p>
          <p>
            <ActionButton small variant="primary" icon="refresh" action={() => start()}>
              {t('action.retry')}
            </ActionButton>
          </p>
        </Notice>
      )}
      <form class="card section form" onSubmit={start} noValidate>
        <Field label={t('add.code')} hint={parsed && 'kind' in parsed ? (parsed.kind === 'qr' ? t('add.code_is_qr') : t('add.code_is_manual')) : t('add.code_hint')} error={codeError}>
          {(id) => (
            <input
              id={id}
              class="mono input-lg"
              value={raw}
              placeholder="MT:… / 1234-567-8901"
              autoComplete="off"
              autoCapitalize="characters"
              spellcheck={false}
              inputMode="text"
              onInput={(e) => setRaw(e.currentTarget.value)}
              aria-invalid={!!codeError}
            />
          )}
        </Field>
        <Field label={t('add.name')} hint={t('add.name_hint')}>
          {(id) => <input id={id} value={name} maxLength={60} placeholder={t('add.name_placeholder')} onInput={(e) => setName(e.currentTarget.value)} />}
        </Field>
        {nets.length > 1 && (
          <Field label={t('add.matter_network')} hint={t('add.matter_network_hint')}>
            {(id) => (
              <select id={id} value={target?.id ?? ''} onChange={(e) => setNetId(e.currentTarget.value)}>
                {nets.map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.primary ? t('add.matter_network_primary', { name: n.name }) : n.name}
                  </option>
                ))}
              </select>
            )}
          </Field>
        )}
        <Toggle label={t('add.network_only')} hint={t('add.network_only_hint')} checked={networkOnly} onChange={setNetworkOnly} />
        <details class="disclosure">
          <summary>
            <span>{t('add.net_title')}</span>
            <span class="muted small">{net === 'stored' ? storedText : net === 'wifi' ? t('add.net_wifi') : t('add.net_thread')}</span>
          </summary>
          <div class="disclosure-body">
            <p class="hint">{t('add.net_text')}</p>
            <div class="radios" role="radiogroup" aria-label={t('add.net_title')}>
              {(['stored', 'wifi', 'thread'] as NetChoice[]).map((c) => (
                <label key={c} class="radio">
                  <input type="radio" name="net" checked={net === c} onChange={() => setNet(c)} />
                  <span>{c === 'stored' ? `${t('add.net_use_stored')} (${storedText})` : c === 'wifi' ? t('add.net_wifi') : t('add.net_thread')}</span>
                </label>
              ))}
            </div>
            {net === 'wifi' && (
              <div class="field-pair">
                <Field label={t('net.wifi_ssid')} error={touched && !ssid.trim() ? t('net.wifi_ssid_missing') : null}>
                  {(id) => <input id={id} value={ssid} maxLength={32} autoComplete="off" spellcheck={false} onInput={(e) => setSsid(e.currentTarget.value)} />}
                </Field>
                <Field label={t('net.wifi_password')}>{(id) => <Secret id={id} value={wifiPassword} onInput={setWifiPassword} />}</Field>
              </div>
            )}
            {net === 'thread' && (
              <Field label={t('net.thread_dataset')} hint={t('net.thread_dataset_hint')} error={datasetBad ? t('net.thread_dataset_bad') : touched && !dataset.trim() ? t('net.thread_dataset_missing') : null}>
                {(id) => <textarea id={id} class="mono" rows={3} value={dataset} spellcheck={false} onInput={(e) => setDataset(e.currentTarget.value)} />}
              </Field>
            )}
          </div>
        </details>
        <div class="form-actions">
          <button type="submit" class="btn btn-primary">
            <Icon name="plus" size={18} />
            <span>{t('add.submit')}</span>
          </button>
        </div>
      </form>
      <Section title={t('add.help_title')} icon="info">
        <h3 class="h3">{t('add.help_new_title')}</h3>
        <p>{t('add.help_new')}</p>
        <h3 class="h3">{t('add.help_share_title')}</h3>
        <p>{t('add.help_share')}</p>
        <ul class="bullets">
          <li>{t('add.help_apple')}</li>
          <li>{t('add.help_google')}</li>
          <li>{t('add.help_alexa')}</li>
          <li>{t('add.help_smartthings')}</li>
        </ul>
      </Section>
      <Discover />
    </div>
  );
}
