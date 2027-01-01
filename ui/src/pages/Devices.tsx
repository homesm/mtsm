// The home page: every device with its state, quick controls and readings, kept live. A
// bridge's devices are cards of their own, right after the bridge's.
import { signal } from '@preact/signals';
import type { ComponentChildren } from 'preact';
import { useEffect, useMemo, useState } from 'preact/hooks';
import type { AttributeTree, NodeSummary } from '../api';
import { EndpointControls, OnOffSwitch } from '../components/controls';
import { Icon, type IconName } from '../components/icons';
import { ActionButton, Availability, Empty, Notice, Spinner } from '../components/ui';
import { nodeName } from '../format';
import { t, tn } from '../i18n';
import { attestationProblems, attr, CL, endpointViews, kindIcon, nodeBattery, nodeKind, type EndpointView, type Reading } from '../matter';
import { href } from '../router';
import { liveOf, loadNodes, networks, nodes, nodesState } from '../state';

const ALL = 'all';
/** The network the list shows (kept while the page is open in this tab). */
const netFilter = signal(ALL);

/** Endpoints a card shows before "Show more" (a device can have many). */
const CARD_ENDPOINTS = 4;

const nodeHref = (n: NodeSummary, ep?: number) => href(`/nodes/${encodeURIComponent(String(n.node_id))}${ep === undefined ? '' : `?ep=${ep}`}`);

function BatteryChip({ b }: { b: Reading }) {
  return (
    <span class={`chip${b.alert ? ' chip-alert' : ''}`} title={b.label}>
      <Icon name="battery" size={14} />
      <span class="sr-only">{b.label}: </span>
      {b.text}
    </span>
  );
}

function Card({
  node,
  id,
  icon,
  title,
  sub,
  views,
  name,
  status,
  available,
  tree,
  empty,
  endpoint,
}: {
  node: NodeSummary;
  id: string;
  icon: IconName;
  title: string;
  sub: string;
  views: EndpointView[];
  name: string;
  status: ComponentChildren;
  available: boolean;
  tree: AttributeTree | null;
  empty?: string;
  /** The bridged device's endpoint the card is for. */
  endpoint?: number;
}) {
  const [all, setAll] = useState(false);
  const single = views.length === 1 ? views[0] : undefined;
  const on = views.some((v) => v.onOff?.on);
  const shown = all ? views : views.slice(0, CARD_ENDPOINTS);
  // Controls act on the node; an unreachable bridged device is shown as offline.
  const n = available === node.available ? node : { ...node, available };
  return (
    <article class={`card device-card${available ? '' : ' is-offline'}`} aria-labelledby={id}>
      <header class="dc-head">
        <span class={`kind-icon${on && available ? ' on' : ''}`}>
          <Icon name={icon} size={22} />
        </span>
        <div class="dc-title">
          <a id={id} class="dc-name" href={nodeHref(node, endpoint)}>
            {title}
          </a>
          {sub && <span class="dc-sub">{sub}</span>}
        </div>
        {single?.onOff && <OnOffSwitch node={n} view={single} label={title} />}
      </header>
      <div class="dc-status">{status}</div>
      {tree === null ? (
        <div class="dc-wait">
          <Spinner size={14} />
          <span>{t('devices.reading')}</span>
        </div>
      ) : views.length ? (
        <div class="dc-body">
          {shown.map((v) => (
            <EndpointControls key={v.ep} node={n} view={v} name={name} showLabel={views.length > 1} withSwitch={views.length > 1} />
          ))}
          {views.length > CARD_ENDPOINTS && (
            <button type="button" class="link-btn" aria-expanded={all} onClick={() => setAll(!all)}>
              {all ? t('devices.show_less') : tn('devices.show_more', views.length - CARD_ENDPOINTS)}
            </button>
          )}
        </div>
      ) : (
        <p class="dc-none">{empty ?? t('devices.no_controls')}</p>
      )}
    </article>
  );
}

/** A node's cards: one for a device; for a bridge, its own and one per bridged device. */
export function NodeCards({ node }: { node: NodeSummary }) {
  const tree = liveOf(node.node_id).tree.value;
  const views = useMemo(() => endpointViews(node, tree), [node, tree]);
  const name = nodeName(node);
  const key = String(node.node_id);
  const unverified = attestationProblems(node.attestation_notes).length > 0 && (
    <span class="chip chip-warn" title={t('device.attestation_warning')}>
      <Icon name="shield" size={14} />
      {t('devices.unverified')}
    </span>
  );
  if (!node.is_bridge) {
    const battery = nodeBattery(node, tree);
    return (
      <Card
        node={node}
        id={`dc-${key}`}
        icon={kindIcon[nodeKind(node)]}
        title={name}
        sub={[node.vendor_name, node.product_name].filter(Boolean).join(' · ')}
        views={views}
        name={name}
        available={node.available}
        tree={tree}
        status={
          <>
            <Availability node={node} />
            {battery && <BatteryChip b={battery} />}
            {unverified}
          </>
        }
      />
    );
  }
  return (
    <>
      <Card
        node={node}
        id={`dc-${key}`}
        icon="bridge"
        title={name}
        sub={[node.vendor_name, node.product_name].filter(Boolean).join(' · ')}
        views={[]}
        name={name}
        available={node.available}
        tree={tree}
        empty={tn('devices.bridge_devices', views.length)}
        status={
          <>
            <Availability node={node} />
            {unverified}
          </>
        }
      />
      {views.map((v) => {
        const label = v.label ?? t('endpoint.n', { n: v.ep });
        // Bridged Device Basic Information: Reachable.
        const reachable = attr(tree, v.ep, CL.bridgedBasic, 17) !== false;
        const available = node.available && reachable;
        const battery = v.readings.find((r) => r.key === 'battery');
        const view = battery ? { ...v, readings: v.readings.filter((r) => r !== battery) } : v;
        return (
          <Card
            key={v.ep}
            node={node}
            endpoint={v.ep}
            id={`dc-${key}-${v.ep}`}
            icon={kindIcon[v.kind]}
            title={label}
            sub={t('devices.via', { bridge: name })}
            views={[view]}
            name={label}
            available={available}
            tree={tree}
            status={
              <>
                {available ? <span class="badge badge-ok">{t('state.online')}</span> : <span class="badge badge-off">{t('state.offline')}</span>}
                {battery && <BatteryChip b={battery} />}
              </>
            }
          />
        );
      })}
    </>
  );
}

function Skeleton() {
  return (
    <div class="grid" aria-hidden="true">
      {[0, 1, 2].map((i) => (
        <div key={i} class="card device-card skeleton">
          <div class="sk sk-head" />
          <div class="sk sk-line" />
          <div class="sk sk-line short" />
        </div>
      ))}
    </div>
  );
}

export function Devices() {
  const [query, setQuery] = useState('');
  useEffect(() => {
    document.title = `${t('nav.devices')} · mtsm`;
  }, []);
  const list = useMemo(
    () => [...nodes.value.values()].sort((a, b) => nodeName(a).localeCompare(nodeName(b), undefined, { numeric: true, sensitivity: 'base' })),
    [nodes.value],
  );
  const q = query.trim().toLowerCase();
  const matches = (n: NodeSummary) => {
    if ([nodeName(n), n.vendor_name, n.product_name].some((s) => s?.toLowerCase().includes(q))) return true;
    // A bridge matches by its devices' names too.
    const tree = liveOf(n.node_id).tree.peek();
    return n.is_bridge && n.endpoints.some((ep) => String(attr(tree, ep.id, CL.bridgedBasic, 5) ?? '').toLowerCase().includes(q));
  };
  const nets = networks.value;
  const many = nets.length > 1;
  const filter = many && nets.some((n) => n.id === netFilter.value) ? netFilter.value : ALL;
  const inNet = (n: NodeSummary, id: string) => (n.network ?? '').toUpperCase() === id.toUpperCase();
  const shown = (q ? list.filter(matches) : list).filter((n) => filter === ALL || inNet(n, filter));
  const online = list.filter((n) => n.available).length;
  const state = nodesState.value;
  // With several networks the devices are grouped by network; a device of a network this page
  // does not know yet goes under "Other".
  const groups = many
    ? [
        ...nets.filter((net) => filter === ALL || net.id === filter).map((net) => ({ key: net.id, title: net.name, list: shown.filter((n) => inNet(n, net.id)) })),
        { key: 'other', title: t('devices.other_network'), list: shown.filter((n) => !nets.some((net) => inNet(n, net.id))) },
      ].filter((g) => g.list.length || (g.key !== 'other' && !q))
    : [{ key: 'all', title: '', list: shown }];
  return (
    <div class="page">
      <header class="page-head">
        <div>
          <h1>{t('devices.title')}</h1>
          {state === 'ready' && list.length > 0 && <p class="page-sub">{t('devices.summary', { online, total: list.length })}</p>}
        </div>
        <div class="page-actions">
          {list.length > 4 && (
            <div class="search">
              <Icon name="search" size={18} />
              <input type="search" value={query} placeholder={t('devices.search')} aria-label={t('devices.search')} onInput={(e) => setQuery(e.currentTarget.value)} />
            </div>
          )}
          <a class="btn btn-primary" href={href('/add')}>
            <Icon name="plus" size={18} />
            <span>{t('devices.add')}</span>
          </a>
        </div>
      </header>
      {state === 'loading' && <Skeleton />}
      {state === 'error' && (
        <Notice kind="error" title={t('devices.load_failed')}>
          <p>
            <ActionButton small icon="refresh" action={loadNodes}>
              {t('action.retry')}
            </ActionButton>
          </p>
        </Notice>
      )}
      {state === 'ready' && list.length === 0 && (
        <Empty icon="devices" title={t('devices.empty_title')}>
          <p>{t('devices.empty_text')}</p>
          <a class="btn btn-primary" href={href('/add')}>
            <Icon name="plus" size={18} />
            <span>{t('devices.add_first')}</span>
          </a>
        </Empty>
      )}
      {state === 'ready' && list.length > 0 && many && (
        <div class="chips-filter" role="group" aria-label={t('devices.filter_network')}>
          {[{ id: ALL, name: t('devices.all_networks'), count: list.length }, ...nets.map((n) => ({ id: n.id, name: n.name, count: list.filter((x) => inNet(x, n.id)).length }))].map((c) => (
            <button key={c.id} type="button" class={`chip chip-btn${filter === c.id ? ' selected' : ''}`} aria-pressed={filter === c.id} onClick={() => (netFilter.value = c.id)}>
              {c.name}
              <span class="chip-count">{c.count}</span>
            </button>
          ))}
        </div>
      )}
      {state === 'ready' && list.length > 0 && q && shown.length === 0 && <p class="muted">{t('devices.no_match', { q: query })}</p>}
      {state === 'ready' &&
        list.length > 0 &&
        groups.map((g) =>
          many ? (
            <section key={g.key} class="net-group" aria-labelledby={`ng-${g.key}`}>
              <h2 id={`ng-${g.key}`} class="net-head">
                <Icon name="network" size={18} />
                {g.title}
                <span class="muted small">{tn('networks.devices', g.list.length)}</span>
              </h2>
              {g.list.length ? (
                <div class="grid">
                  {g.list.map((n) => (
                    <NodeCards key={String(n.node_id)} node={n} />
                  ))}
                </div>
              ) : (
                <p class="muted small">{t('devices.network_empty')}</p>
              )}
            </section>
          ) : (
            g.list.length > 0 && (
              <div key={g.key} class="grid">
                {g.list.map((n) => (
                  <NodeCards key={String(n.node_id)} node={n} />
                ))}
              </div>
            )
          ),
        )}
    </div>
  );
}
