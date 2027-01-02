// One device: its name (renamed in place), state and details, the actions on it (identify,
// ping, interview, share with another app, other administrators, remove), its controls, and
// the advanced view of every endpoint, cluster, attribute, command and event.
import type { ComponentChildren } from 'preact';
import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import { api, type Fabric, type NodeSummary, type ShareWindow } from '../api';
import { EndpointControls } from '../components/controls';
import { confirm, Dialog } from '../components/dialog';
import { Icon } from '../components/icons';
import { lazy } from '../components/lazy';
import { errorText, toast } from '../components/toast';
import { ActionButton, Availability, CopyButton, Empty, Loading, Notice, Section, Spinner, useNow } from '../components/ui';
import { ago, dateTime, dec, duration, hex, manualCode, mmss, nodeName } from '../format';
import { t, tn } from '../i18n';
import { attestationProblems, CL, endpointViews, identifyEndpoint, kindIcon, nodeBattery, nodeKind } from '../matter';
import { href, navigate } from '../router';
import { forgetNode, liveOf, networkOf, networks, nodes, nodesState, updateNode } from '../state';

const Advanced = lazy(() => import('./Advanced').then((m) => m.Advanced));

function Rename({ node }: { node: NodeSummary }) {
  const [editing, setEditing] = useState(false);
  const [value, setValue] = useState('');
  const [busy, setBusy] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const name = nodeName(node);
  useEffect(() => {
    if (editing) input.current?.select();
  }, [editing]);
  const save = async (e?: Event) => {
    e?.preventDefault();
    const v = value.trim();
    if (v === (node.custom_name ?? '')) {
      setEditing(false);
      return;
    }
    setBusy(true);
    try {
      updateNode(await api.rename(node.node_id, v || null));
      setEditing(false);
      toast.ok(v ? t('device.renamed') : t('device.name_cleared'));
    } catch (err) {
      toast.error(err, t('device.rename_failed'));
    } finally {
      setBusy(false);
    }
  };
  if (!editing) {
    return (
      <div class="title-row">
        <h1>{name}</h1>
        <button
          type="button"
          class="icon-btn"
          aria-label={t('device.rename')}
          title={t('device.rename')}
          onClick={() => {
            setValue(node.custom_name ?? name);
            setEditing(true);
          }}
        >
          <Icon name="edit" size={18} />
        </button>
      </div>
    );
  }
  return (
    <form class="rename" onSubmit={save}>
      <label class="sr-only" for="rename">
        {t('device.rename')}
      </label>
      <input
        id="rename"
        ref={input}
        value={value}
        maxLength={60}
        placeholder={node.node_label || node.product_name || ''}
        onInput={(e) => setValue(e.currentTarget.value)}
        onKeyDown={(e) => {
          if (e.key === 'Escape') setEditing(false);
        }}
        disabled={busy}
      />
      <button type="submit" class="btn btn-primary btn-sm" disabled={busy}>
        {busy ? <Spinner size={14} /> : <Icon name="check" size={16} />}
        <span>{t('action.save')}</span>
      </button>
      <button type="button" class="btn btn-sm" onClick={() => setEditing(false)} disabled={busy}>
        {t('action.cancel')}
      </button>
      <p class="hint">{t('device.rename_hint')}</p>
    </form>
  );
}

function ShareDialog({ node, onClose }: { node: NodeSummary; onClose: () => void }) {
  const [w, setW] = useState<ShareWindow | null>(null);
  const [qr, setQr] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [until, setUntil] = useState(0);
  const now = useNow(1000);
  const open = async () => {
    setError(null);
    setW(null);
    setQr(null);
    try {
      const r = await api.share(node.node_id);
      setW(r);
      setUntil(Date.now() + r.timeout_s * 1000);
      // The CSP allows images from data: URLs (not blob:), so the SVG goes into one.
      api.qr(r.qr_code).then(
        (svg) => setQr(`data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`),
        () => {},
      );
    } catch (e) {
      setError(errorText(e));
    }
  };
  useEffect(() => {
    void open();
  }, []);
  const left = (until - now) / 1000;
  return (
    <Dialog title={t('share.title', { name: nodeName(node) })} onClose={onClose}>
      {!w && !error && <Loading label={t('share.opening')} />}
      {error && (
        <Notice kind="error" title={t('share.failed')}>
          <p>{error}</p>
          <p>
            <ActionButton small icon="refresh" action={open}>
              {t('action.retry')}
            </ActionButton>
          </p>
        </Notice>
      )}
      {w && (
        <div class="share">
          <p>{t('share.text')}</p>
          <div class="share-codes">
            <div class="qr-box">{qr ? <img src={qr} alt={t('share.qr_alt')} width={200} height={200} /> : <Spinner />}</div>
            <div class="share-manual">
              <span class="muted small">{t('share.manual')}</span>
              <span class="code-big">{manualCode(w.manual_code)}</span>
              <CopyButton text={w.manual_code} />
            </div>
          </div>
          {left > 0 ? (
            <p class="countdown" aria-live="off">
              <Icon name="info" size={16} />
              {t('share.open_for', { time: mmss(left) })}
            </p>
          ) : (
            <Notice kind="warn" title={t('share.closed')}>
              <p>
                <ActionButton small icon="refresh" action={open}>
                  {t('share.again')}
                </ActionButton>
              </p>
            </Notice>
          )}
        </div>
      )}
    </Dialog>
  );
}

function FabricsDialog({ node, onClose }: { node: NodeSummary; onClose: () => void }) {
  const [list, setList] = useState<Fabric[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const load = async () => {
    setError(null);
    try {
      setList(await api.fabrics(node.node_id));
    } catch (e) {
      setError(errorText(e));
    }
  };
  useEffect(() => {
    void load();
  }, []);
  return (
    <Dialog title={t('fabrics.title')} onClose={onClose}>
      <p class="hint">{t('fabrics.text')}</p>
      {!list && !error && <Loading />}
      {error && <Notice kind="error">{error}</Notice>}
      {list && (
        <ul class="list">
          {list.map((f) => {
            const who = f.label || f.vendor_name || t('fabrics.unknown_vendor', { vendor: hex(f.vendor_id) });
            return (
              <li key={f.fabric_index} class="list-item">
                <Icon name="shield" />
                <div class="list-main">
                  <strong>
                    {who}
                    {f.ours && <span class="badge badge-ok">{t('fabrics.ours')}</span>}
                  </strong>
                  <span class="muted small">
                    {[f.vendor_name && f.label ? f.vendor_name : null, t('fabrics.vendor', { vendor: hex(f.vendor_id) }), t('fabrics.index', { n: f.fabric_index })].filter(Boolean).join(' · ')}
                  </span>
                </div>
                {!f.ours && (
                  <ActionButton
                    small
                    variant="danger"
                    icon="trash"
                    action={async () => {
                      const ok = await confirm({ title: t('fabrics.remove_title', { who }), body: t('fabrics.remove_text'), confirm: t('action.remove'), danger: true });
                      if (!ok) return;
                      await api.removeFabric(node.node_id, f.fabric_index);
                      toast.ok(t('fabrics.removed', { who }));
                      await load();
                    }}
                  >
                    {t('action.remove')}
                  </ActionButton>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </Dialog>
  );
}

function Detail({ label, children, mono }: { label: string; children: ComponentChildren; mono?: boolean }) {
  return (
    <div class="detail">
      <dt>{label}</dt>
      <dd class={mono ? 'mono' : undefined}>{children ?? '—'}</dd>
    </div>
  );
}

export function DevicePage({ id, ep }: { id: string; ep?: number | null }) {
  const node = nodes.value.get(id);
  const l = liveOf(id);
  const tree = l.tree.value;
  const reportAt = l.reportAt.value;
  const now = useNow(5000);
  const [dialog, setDialog] = useState<'share' | 'fabrics' | null>(null);
  const [advanced, setAdvanced] = useState(false);
  const views = useMemo(() => (node ? endpointViews(node, tree) : []), [node, tree]);
  useEffect(() => {
    document.title = `${node ? nodeName(node) : t('device.title')} · mtsm`;
  }, [node?.name]);
  // Opened for one of a bridge's devices: show its controls.
  const ready = tree !== null && views.length > 0;
  useEffect(() => {
    if (ep === null || ep === undefined || !ready) return;
    // After the shell has moved to the top of the new page.
    let timer: ReturnType<typeof setTimeout> | undefined;
    const later = setTimeout(() => {
      const el = document.getElementById(`ep-${ep}`);
      if (!el) return;
      el.scrollIntoView({ block: 'center' });
      el.classList.add('flash');
      timer = setTimeout(() => el.classList.remove('flash'), 1600);
    }, 0);
    return () => {
      clearTimeout(later);
      clearTimeout(timer);
    };
  }, [ep, ready]);

  if (!node) {
    if (nodesState.value === 'loading') return <Loading />;
    return (
      <div class="page">
        <Empty icon="chip" title={t('device.missing')}>
          <p>
            <a href={href('/')}>{t('missing.back')}</a>
          </p>
        </Empty>
      </div>
    );
  }
  const name = nodeName(node);
  const kind = nodeKind(node);
  const battery = nodeBattery(node, tree);
  const identify = identifyEndpoint(node);
  const problems = attestationProblems(node.attestation_notes);
  const network = networkOf(node.network);

  const remove = async () => {
    const ok = await confirm({
      title: t('device.remove_title', { name }),
      body: (
        <>
          <p>{t('device.remove_text')}</p>
          {!node.available && <p class="small">{t('device.remove_offline')}</p>}
        </>
      ),
      confirm: t('device.remove'),
      danger: true,
    });
    if (!ok) return;
    await api.remove(node.node_id);
    forgetNode(node.node_id);
    toast.ok(t('device.removed', { name }));
    navigate('/');
  };

  return (
    <div class="page">
      <a class="back" href={href('/')}>
        <Icon name="back" size={18} />
        <span>{t('nav.devices')}</span>
      </a>
      <header class="device-head card">
        <span class="kind-icon kind-lg">
          <Icon name={kindIcon[kind]} size={28} />
        </span>
        <div class="device-title">
          <Rename node={node} />
          <p class="page-sub">{[node.vendor_name, node.product_name].filter(Boolean).join(' · ') || t('device.unknown_product')}</p>
          <div class="dc-status">
            <Availability node={node} />
            {battery && (
              <span class={`chip${battery.alert ? ' chip-alert' : ''}`}>
                <Icon name="battery" size={14} />
                {battery.label} {battery.text}
              </span>
            )}
            {reportAt && <span class="muted small">{t('device.last_report', { when: ago(reportAt, now) })}</span>}
          </div>
        </div>
      </header>

      {node.attestation_notes.length > 0 && (
        <Notice kind={problems.length ? 'warn' : 'info'} title={t('device.attestation_title')} icon="shield">
          {problems.length > 0 && <p>{t('device.attestation_warning')}</p>}
          <ul class="bullets small">
            {node.attestation_notes.map((n, i) => (
              <li key={i}>{n}</li>
            ))}
          </ul>
        </Notice>
      )}
      {!node.available && node.last_error && (
        <Notice kind="error" title={t('device.unreachable')}>
          <p class="small">
            {node.last_error}
            {node.failures > 0 && ` · ${tn('device.failures', node.failures)}`}
          </p>
        </Notice>
      )}

      <div class="toolbar" role="toolbar" aria-label={t('device.actions')}>
        {identify !== null && (
          <ActionButton
            icon="eye"
            disabled={!node.available}
            failure={t('device.identify_failed')}
            action={async () => {
              await api.command(node.node_id, identify, CL.identify, 'Identify', { identifyTime: 10 });
              toast.ok(t('device.identifying'));
            }}
          >
            {t('device.identify')}
          </ActionButton>
        )}
        <ActionButton
          icon="pulse"
          action={async () => {
            const r = await api.ping(node.node_id);
            if (r.answered) toast.ok(t('device.ping_ok', { ms: r.ms }));
            else toast.info(t('device.ping_none', { ms: r.ms }));
          }}
        >
          {t('device.ping')}
        </ActionButton>
        <ActionButton
          icon="refresh"
          disabled={!node.available}
          failure={t('device.interview_failed')}
          action={async () => {
            updateNode(await api.interview(node.node_id));
            toast.ok(t('device.interviewed'));
          }}
        >
          {t('device.interview')}
        </ActionButton>
        <button type="button" class="btn" disabled={!node.available} onClick={() => setDialog('share')}>
          <Icon name="share" size={18} />
          <span>{t('device.share')}</span>
        </button>
        <button type="button" class="btn" disabled={!node.available} onClick={() => setDialog('fabrics')}>
          <Icon name="shield" size={18} />
          <span>{t('device.fabrics')}</span>
        </button>
        <ActionButton icon="trash" variant="danger" action={remove} failure={t('device.remove_failed')}>
          {t('device.remove')}
        </ActionButton>
      </div>

      <Section title={t('device.controls')} icon={kindIcon[kind]}>
        {tree === null ? (
          <Loading label={t('devices.reading')} />
        ) : views.length ? (
          <div class="ep-list">
            {views.map((v) => (
              <EndpointControls key={v.ep} id={`ep-${v.ep}`} node={node} view={v} name={name} showLabel={views.length > 1} />
            ))}
          </div>
        ) : (
          <p class="muted">{t('device.no_controls')}</p>
        )}
      </Section>

      <Section title={t('device.details')} icon="info">
        <dl class="details">
          <Detail label={t('device.vendor')}>
            {node.vendor_name ?? '—'} <span class="muted mono small">{hex(node.vendor_id)}</span>
          </Detail>
          <Detail label={t('device.product')}>
            {node.product_name ?? '—'} <span class="muted mono small">{hex(node.product_id)}</span>
          </Detail>
          <Detail label={t('device.serial')} mono>
            {node.serial_number}
          </Detail>
          <Detail label={t('device.software')}>{node.software_version}</Detail>
          <Detail label={t('device.hardware')}>{node.hardware_version}</Detail>
          {(networks.value.length > 1 || network) && (
            <Detail label={t('device.network')}>
              {network ? <a href={href('/settings')}>{network.name}</a> : <span class="mono">{node.network}</span>}
              {network?.primary && networks.value.length > 1 && <span class="muted small"> · {t('networks.primary')}</span>}
            </Detail>
          )}
          <Detail label={t('device.node_id')} mono>
            {dec(node.node_id)} ({hex(node.node_id, 16)})
          </Detail>
          {node.node_label && <Detail label={t('device.label')}>{node.node_label}</Detail>}
          <Detail label={t('device.addresses')} mono>
            {node.addresses.length ? node.addresses.map((a) => <div key={a}>{a}</div>) : null}
          </Detail>
          <Detail label={t('device.state')}>{t(`conn.${node.state}`)}</Detail>
          <Detail label={t('device.last_report_label')}>{reportAt ? ago(reportAt, now) : t('device.never')}</Detail>
          <Detail label={t('device.subscription')}>
            {node.subscription_max_interval_s !== null ? t('device.subscription_value', { time: duration(node.subscription_max_interval_s) }) : null}
          </Detail>
          <Detail label={t('device.commissioned')}>{dateTime(node.commissioned_at)}</Detail>
          <Detail label={t('device.interviewed_at')}>{dateTime(node.last_interview)}</Detail>
          {node.is_bridge && <Detail label={t('device.bridge')}>{tn('device.parts', node.parts)}</Detail>}
          <Detail label={t('device.cached')}>{node.attributes_cached}</Detail>
          {node.failures > 0 && <Detail label={t('device.failures_label')}>{node.failures}</Detail>}
          {node.unique_id && (
            <Detail label={t('device.unique_id')} mono>
              {node.unique_id}
            </Detail>
          )}
        </dl>
      </Section>

      <section class="advanced-toggle">
        <button type="button" class="btn btn-ghost" aria-expanded={advanced} onClick={() => setAdvanced(!advanced)}>
          <Icon name={advanced ? 'down' : 'next'} size={18} />
          <span>{t('device.advanced')}</span>
        </button>
        <span class="muted small">{t('device.advanced_hint')}</span>
      </section>
      {advanced && <Advanced node={node} />}

      {dialog === 'share' && <ShareDialog node={node} onClose={() => setDialog(null)} />}
      {dialog === 'fabrics' && <FabricsDialog node={node} onClose={() => setDialog(null)} />}
    </div>
  );
}
