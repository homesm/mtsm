// mtsm's Matter networks (each one a fabric with its own devices): the list with device
// counts, creating one, renaming it or changing its label, removing an empty one.
import { useState } from 'preact/hooks';
import { api, type Network } from '../api';
import { confirm, Dialog } from '../components/dialog';
import { Icon } from '../components/icons';
import { errorText, toast } from '../components/toast';
import { ActionButton, Field, Section } from '../components/ui';
import { dateTime } from '../format';
import { t, tn } from '../i18n';
import { loadNetworks, networks, nodes } from '../state';

/** Devices and those online per network, from the nodes as they are now. */
export function useNetworkCounts(): Map<string, { total: number; online: number }> {
  const m = new Map<string, { total: number; online: number }>();
  for (const n of nodes.value.values()) {
    const k = (n.network ?? '').toUpperCase();
    const c = m.get(k) ?? { total: 0, online: 0 };
    c.total++;
    if (n.available) c.online++;
    m.set(k, c);
  }
  return m;
}

const LABEL_MAX = 32;

function NetworkDialog({ network, onClose }: { network: Network | null; onClose: () => void }) {
  const [name, setName] = useState(network?.name ?? '');
  const [label, setLabel] = useState(network?.label ?? '');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const labelLong = [...label].length > LABEL_MAX;
  const submit = async (e: Event) => {
    e.preventDefault();
    if (!name.trim() || labelLong) return;
    setBusy(true);
    setError(null);
    try {
      if (network) {
        const change: { name?: string; label?: string } = {};
        if (name.trim() !== network.name) change.name = name.trim();
        if (label.trim() !== network.label) change.label = label.trim();
        if (Object.keys(change).length) await api.updateNetwork(network.id, change);
        toast.ok(t('networks.saved'));
      } else {
        await api.createNetwork(name.trim(), label.trim() || undefined);
        toast.ok(t('networks.created', { name: name.trim() }));
      }
      await loadNetworks();
      onClose();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog title={network ? t('networks.edit_title', { name: network.name }) : t('networks.new')} onClose={onClose}>
      <form class="stack" onSubmit={submit} noValidate>
        {!network && <p class="hint">{t('networks.new_text')}</p>}
        <Field label={t('networks.name')} hint={t('networks.name_hint')} error={!name.trim() && error !== null ? t('networks.name_missing') : null}>
          {(id) => <input id={id} value={name} maxLength={60} autoFocus onInput={(e) => setName(e.currentTarget.value)} />}
        </Field>
        <Field label={t('networks.label')} hint={t('networks.label_hint', { n: LABEL_MAX })} error={labelLong ? t('set.fabric_label_long') : null}>
          {(id) => <input id={id} value={label} maxLength={LABEL_MAX} placeholder="mtsm" onInput={(e) => setLabel(e.currentTarget.value)} />}
        </Field>
        {network && label.trim() !== network.label && <p class="hint">{t('networks.label_change')}</p>}
        {error && (
          <p class="field-error" role="alert">
            {error}
          </p>
        )}
        <div class="form-actions">
          <button type="submit" class="btn btn-primary" disabled={busy || !name.trim() || labelLong}>
            {network ? t('action.save') : t('networks.create')}
          </button>
          <button type="button" class="btn btn-ghost" onClick={onClose}>
            {t('action.cancel')}
          </button>
        </div>
      </form>
    </Dialog>
  );
}

export function NetworksSection() {
  const [editing, setEditing] = useState<Network | 'new' | null>(null);
  const list = networks.value;
  const counts = useNetworkCounts();
  return (
    <Section
      title={t('networks.title')}
      icon="network"
      id="networks"
      actions={
        <button type="button" class="btn btn-sm" onClick={() => setEditing('new')}>
          <Icon name="plus" size={16} />
          <span>{t('networks.new')}</span>
        </button>
      }
    >
      <p class="hint">{t('networks.text')}</p>
      {list.length === 0 ? (
        <p class="muted">{t('common.loading')}</p>
      ) : (
        <ul class="list">
          {list.map((n) => {
            const c = counts.get(n.id.toUpperCase()) ?? { total: n.nodes, online: n.online };
            const removable = c.total === 0 && list.length > 1;
            return (
              <li key={n.id} class="list-item network-item">
                <Icon name="network" />
                <div class="list-main">
                  <strong>
                    {n.name}
                    {n.primary && <span class="badge badge-ok">{t('networks.primary')}</span>}
                  </strong>
                  <span class="small">
                    {tn('networks.devices', c.total)}
                    {c.total > 0 && ` · ${t('networks.online', { n: c.online })}`}
                    {' · '}
                    {t('networks.label_is', { label: n.label || '—' })}
                  </span>
                  <span class="muted small mono">
                    {t('networks.ids', { id: n.id, fabric: n.fabric_id })}
                  </span>
                  <span class="muted small">{t('networks.created_at', { when: dateTime(n.created_at) })}</span>
                </div>
                <div class="btn-row">
                  <button type="button" class="btn btn-sm" onClick={() => setEditing(n)} aria-label={t('networks.edit_title', { name: n.name })}>
                    <Icon name="edit" size={16} />
                    <span>{t('networks.edit')}</span>
                  </button>
                  <ActionButton
                    small
                    variant="danger"
                    icon="trash"
                    disabled={!removable}
                    title={removable ? undefined : list.length <= 1 ? t('networks.last') : t('networks.not_empty')}
                    aria-label={t('networks.remove_title', { name: n.name })}
                    action={async () => {
                      const ok = await confirm({ title: t('networks.remove_title', { name: n.name }), body: t('networks.remove_text'), confirm: t('action.remove'), danger: true });
                      if (!ok) return;
                      await api.removeNetwork(n.id);
                      toast.ok(t('networks.removed', { name: n.name }));
                      await loadNetworks();
                    }}
                  />
                </div>
              </li>
            );
          })}
        </ul>
      )}
      {editing && <NetworkDialog network={editing === 'new' ? null : editing} onClose={() => setEditing(null)} />}
    </Section>
  );
}
