// The quick controls and readings of one endpoint: switches, sliders, cover and lock buttons,
// thermostat and fan, and sensor values. Used by the device list and the device page.
import { useState } from 'preact/hooks';
import { api, type NodeSummary } from '../api';
import { num, t, type Key } from '../i18n';
import { CL, hexToHs, hsToHex, kindIcon, type EndpointView, type Reading } from '../matter';
import { setAttribute, liveOf } from '../state';
import { confirm } from './dialog';
import { Icon } from './icons';
import { ActionButton, Range, Switch, useId } from './ui';
import { toast } from './toast';

const cmd = (n: NodeSummary, ep: number, cluster: number, name: string, payload: object = {}) => api.command(n.node_id, ep, cluster, name, payload);

/** Sends a change and shows it at once; puts the old value back when the device refuses. */
async function optimistic(n: NodeSummary, ep: number, cluster: number, attribute: number, value: unknown, send: () => Promise<unknown>) {
  const tree = liveOf(n.node_id).tree.peek();
  const old = tree?.[ep]?.[cluster]?.attributes[attribute]?.value;
  setAttribute(n.node_id, ep, cluster, attribute, value);
  try {
    await send();
  } catch (e) {
    setAttribute(n.node_id, ep, cluster, attribute, old);
    throw e;
  }
}

async function check(writes: Promise<{ Status: number }[]>) {
  const r = await writes;
  const bad = r.find((x) => x.Status !== 0);
  if (bad) throw new Error(t('error.write_status', { status: `0x${bad.Status.toString(16)}` }));
}

export function OnOffSwitch({ node, view, label }: { node: NodeSummary; view: EndpointView; label: string }) {
  const [busy, setBusy] = useState(false);
  if (!view.onOff) return null;
  return (
    <Switch
      checked={view.onOff.on}
      label={label}
      busy={busy}
      disabled={!node.available}
      onChange={async (on) => {
        setBusy(true);
        try {
          await optimistic(node, view.ep, CL.onOff, 0, on, () => cmd(node, view.ep, CL.onOff, on ? 'On' : 'Off'));
        } catch (e) {
          toast.error(e);
        } finally {
          setBusy(false);
        }
      }}
    />
  );
}

function Readings({ list }: { list: Reading[] }) {
  if (!list.length) return null;
  return (
    <ul class="readings">
      {list.map((r) => (
        <li key={r.key} class={r.alert ? 'reading alert' : 'reading'} title={r.label}>
          <Icon name={r.icon} size={16} />
          {r.labelled ? <span class="reading-label">{r.label}</span> : <span class="sr-only">{r.label}: </span>}
          <span>{r.text}</span>
        </li>
      ))}
    </ul>
  );
}

function Light({ node, v }: { node: NodeSummary; v: EndpointView }) {
  const off = !node.available;
  const colorId = useId('color');
  return (
    <>
      {v.level && (
        <Range
          label={t('control.brightness')}
          value={v.level.value === null ? null : Math.round(1 + ((v.level.value - v.level.min) * 99) / Math.max(1, v.level.max - v.level.min))}
          min={1}
          max={100}
          format={(p) => `${num(p)} %`}
          disabled={off}
          onCommit={(p) => {
            const l = v.level as NonNullable<EndpointView['level']>;
            const level = Math.round(l.min + ((p - 1) * (l.max - l.min)) / 99);
            return optimistic(node, v.ep, CL.level, 0, level, () =>
              cmd(node, v.ep, CL.level, 'MoveToLevelWithOnOff', { level, transitionTime: 0, optionsMask: 0, optionsOverride: 0 }),
            );
          }}
        />
      )}
      {v.colorTemp && (
        <Range
          class="range-ct"
          label={t('control.color_temp')}
          value={v.colorTemp.mireds ? Math.round(1e6 / v.colorTemp.mireds) : null}
          min={Math.round(1e6 / v.colorTemp.max)}
          max={Math.round(1e6 / v.colorTemp.min)}
          step={50}
          format={(k) => `${num(k)} K`}
          disabled={off}
          onCommit={(k) => {
            const c = v.colorTemp as NonNullable<EndpointView['colorTemp']>;
            const mireds = Math.min(c.max, Math.max(c.min, Math.round(1e6 / k)));
            return optimistic(node, v.ep, CL.color, 7, mireds, () =>
              cmd(node, v.ep, CL.color, 'MoveToColorTemperature', { colorTemperatureMireds: mireds, transitionTime: 0, optionsMask: 0, optionsOverride: 0 }),
            );
          }}
        />
      )}
      {v.hueSat && (
        <div class="ctl-row">
          <label for={colorId}>{t('control.color')}</label>
          <input
            id={colorId}
            type="color"
            class="color-input"
            disabled={off}
            value={hsToHex(v.hueSat.hue ?? 0, v.hueSat.sat ?? 0)}
            onChange={async (e) => {
              const { hue, sat } = hexToHs(e.currentTarget.value);
              try {
                await cmd(node, v.ep, CL.color, 'MoveToHueAndSaturation', { hue, saturation: sat, transitionTime: 0, optionsMask: 0, optionsOverride: 0 });
                setAttribute(node.node_id, v.ep, CL.color, 0, hue);
                setAttribute(node.node_id, v.ep, CL.color, 1, sat);
              } catch (err) {
                toast.error(err);
              }
            }}
          />
        </div>
      )}
    </>
  );
}

function Cover({ node, v }: { node: NodeSummary; v: EndpointView }) {
  const c = v.cover as NonNullable<EndpointView['cover']>;
  const off = !node.available;
  return (
    <>
      <div class="btn-row" role="group" aria-label={t('control.cover')}>
        <ActionButton small icon="up" disabled={off} action={() => cmd(node, v.ep, CL.cover, 'UpOrOpen')}>
          {t('cover.open')}
        </ActionButton>
        <ActionButton small icon="stop" disabled={off} action={() => cmd(node, v.ep, CL.cover, 'StopMotion')}>
          {t('cover.stop')}
        </ActionButton>
        <ActionButton small icon="dn" disabled={off} action={() => cmd(node, v.ep, CL.cover, 'DownOrClose')}>
          {t('cover.close')}
        </ActionButton>
      </div>
      {c.positionAware ? (
        <Range
          label={t('control.position')}
          value={c.closed === null ? null : Math.round(100 - c.closed / 100)}
          min={0}
          max={100}
          step={5}
          format={(p) => t('cover.open_pct', { n: num(p) })}
          disabled={off}
          onCommit={(p) => cmd(node, v.ep, CL.cover, 'GoToLiftPercentage', { liftPercent100thsValue: (100 - p) * 100 })}
        />
      ) : null}
    </>
  );
}

const LOCK_STATE: Record<number, Key> = { 0: 'lock.not_fully', 1: 'lock.locked', 2: 'lock.unlocked', 3: 'lock.unlatched' };

function Lock({ node, v, name }: { node: NodeSummary; v: EndpointView; name: string }) {
  const s = (v.lock as NonNullable<EndpointView['lock']>).state;
  const off = !node.available;
  const run = async (lock: boolean) => {
    const ok = await confirm({
      title: lock ? t('lock.confirm_lock', { name }) : t('lock.confirm_unlock', { name }),
      confirm: lock ? t('lock.lock') : t('lock.unlock'),
      danger: !lock,
    });
    if (!ok) return;
    await cmd(node, v.ep, CL.doorLock, lock ? 'LockDoor' : 'UnlockDoor');
    setAttribute(node.node_id, v.ep, CL.doorLock, 0, lock ? 1 : 2);
  };
  return (
    <div class="ctl-row">
      <span class={`lock-state${s === 1 ? ' locked' : ''}`}>
        <Icon name={s === 1 ? 'lock' : 'unlock'} size={18} />
        {s === null ? t('lock.unknown') : t(LOCK_STATE[s] ?? 'lock.unknown')}
      </span>
      <div class="btn-row">
        {s !== 1 && (
          <ActionButton small icon="lock" disabled={off} action={() => run(true)}>
            {t('lock.lock')}
          </ActionButton>
        )}
        {s !== 2 && s !== 3 && (
          <ActionButton small icon="unlock" disabled={off} action={() => run(false)}>
            {t('lock.unlock')}
          </ActionButton>
        )}
      </div>
    </div>
  );
}

const MODES: { id: number; key: Key; when: (th: NonNullable<EndpointView['thermostat']>) => boolean }[] = [
  { id: 0, key: 'thermostat.off', when: () => true },
  { id: 4, key: 'thermostat.heat', when: (th) => th.canHeat },
  { id: 3, key: 'thermostat.cool', when: (th) => th.canCool },
  { id: 1, key: 'thermostat.auto', when: (th) => th.canAuto },
];

function Thermostat({ node, v }: { node: NodeSummary; v: EndpointView }) {
  const th = v.thermostat as NonNullable<EndpointView['thermostat']>;
  const off = !node.available;
  const cooling = th.mode === 3 || (th.canCool && !th.canHeat);
  const target = cooling ? th.cool : th.heat;
  const modeId = useId('mode');
  const step = (delta: number) =>
    optimistic(node, v.ep, CL.thermostat, cooling ? 0x0011 : 0x0012, (target ?? 0) + delta * 10, () =>
      cmd(node, v.ep, CL.thermostat, 'SetpointRaiseLower', { mode: cooling ? 1 : 0, amount: delta }),
    );
  const modes = MODES.filter((m) => m.when(th));
  return (
    <>
      <div class="ctl-row thermostat">
        <div class="setpoint" aria-live="polite">
          <span class="setpoint-label">{cooling ? t('thermostat.cool_to') : t('thermostat.heat_to')}</span>
          <span class="setpoint-value">{target === null ? '—' : `${num(target / 100, 1)} °C`}</span>
        </div>
        <div class="btn-row">
          <ActionButton small icon="minus" aria-label={t('thermostat.lower')} disabled={off || target === null} action={() => step(-5)} />
          <ActionButton small icon="plus" aria-label={t('thermostat.raise')} disabled={off || target === null} action={() => step(5)} />
        </div>
      </div>
      {th.mode !== null && modes.length > 1 && (
        <div class="ctl-row">
          <label for={modeId}>{t('thermostat.mode')}</label>
          <select
            id={modeId}
            value={String(th.mode)}
            disabled={off}
            onChange={async (e) => {
              const m = Number(e.currentTarget.value);
              try {
                await optimistic(node, v.ep, CL.thermostat, 0x001c, m, () => check(api.write(node.node_id, `${v.ep}/${CL.thermostat}/28`, m)));
              } catch (err) {
                toast.error(err);
              }
            }}
          >
            {!modes.some((m) => m.id === th.mode) && <option value={String(th.mode)}>{t('thermostat.other', { n: th.mode })}</option>}
            {modes.map((m) => (
              <option key={m.id} value={String(m.id)}>
                {t(m.key)}
              </option>
            ))}
          </select>
        </div>
      )}
    </>
  );
}

/** FanModeSequence → the modes offered. */
const FAN_SEQUENCES: number[][] = [
  [0, 1, 2, 3],
  [0, 1, 3],
  [0, 1, 2, 3, 5],
  [0, 1, 3, 5],
  [0, 3, 5],
  [0, 3],
];
const FAN_MODE: Record<number, Key> = { 0: 'fan.off', 1: 'fan.low', 2: 'fan.medium', 3: 'fan.high', 4: 'fan.on', 5: 'fan.auto', 6: 'fan.smart' };

function Fan({ node, v }: { node: NodeSummary; v: EndpointView }) {
  const f = v.fan as NonNullable<EndpointView['fan']>;
  const off = !node.available;
  const modes = FAN_SEQUENCES[f.sequence ?? 0] ?? FAN_SEQUENCES[0] ?? [];
  const write = (attribute: number, value: number) =>
    optimistic(node, v.ep, CL.fan, attribute, value, () => check(api.write(node.node_id, `${v.ep}/${CL.fan}/${attribute}`, value)));
  return (
    <>
      <div class="segmented" role="group" aria-label={t('control.fan_mode')}>
        {modes.map((m) => (
          <ActionButton key={m} small class={f.mode === m ? 'active' : ''} aria-pressed={f.mode === m} disabled={off} action={() => write(0, m)}>
            {t(FAN_MODE[m] ?? 'fan.off')}
          </ActionButton>
        ))}
      </div>
      <Range
        label={t('control.fan_speed')}
        value={f.percent ?? f.current}
        min={0}
        max={100}
        step={5}
        format={(p) => `${num(p)} %`}
        disabled={off}
        onCommit={(p) => write(2, p)}
      />
    </>
  );
}

/** One endpoint's controls and readings. `withSwitch` false: the switch is shown elsewhere. */
export function EndpointControls({
  node,
  view,
  name,
  showLabel,
  withSwitch = true,
  id,
}: {
  node: NodeSummary;
  view: EndpointView;
  name: string;
  showLabel?: boolean;
  withSwitch?: boolean;
  /** An id for the block, to link to it. */
  id?: string;
}) {
  const label = view.label ?? t('endpoint.n', { n: view.ep });
  return (
    <div id={id} class={`ep${node.available ? '' : ' unavailable'}`}>
      {(showLabel || (withSwitch && view.onOff)) && (
        <div class="ep-head">
          {showLabel ? (
            <span class="ep-label">
              <Icon name={kindIcon[view.kind]} size={18} />
              <span>{label}</span>
            </span>
          ) : (
            <span class="ep-label">{t('control.power')}</span>
          )}
          {withSwitch && <OnOffSwitch node={node} view={view} label={showLabel ? label : name} />}
        </div>
      )}
      {view.onOff && <Light node={node} v={view} />}
      {view.cover && <Cover node={node} v={view} />}
      {view.lock && <Lock node={node} v={view} name={showLabel ? label : name} />}
      {view.thermostat && <Thermostat node={node} v={view} />}
      {view.fan && <Fan node={node} v={view} />}
      {view.thermostat && view.thermostat.local !== null && !view.readings.some((r) => r.key === 'temperature') && (
        <Readings list={[{ key: 'local', icon: 'thermometer', label: t('reading.temperature'), text: `${num(view.thermostat.local / 100, 1)} °C` }]} />
      )}
      <Readings list={view.readings} />
    </div>
  );
}
