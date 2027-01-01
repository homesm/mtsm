// The advanced view of a device: every endpoint with its device types and clusters; per
// cluster its cached attributes (writable ones editable) and its commands as forms; and the
// device's events as they arrive. Loaded when first opened.
import { useEffect, useMemo, useState } from 'preact/hooks';
import { api, type AttributeEntry, type ClusterAttributes, type ModelCluster, type ModelCommand, type ModelField, type NodeSummary } from '../api';
import { Icon } from '../components/icons';
import { errorText, toast } from '../components/toast';
import { Notice, Section, Spinner, useId } from '../components/ui';
import { clock, compact, hex, isLong, pretty } from '../format';
import { t, tn } from '../i18n';
import { liveOf, setAttribute } from '../state';

// ---------------------------------------------------------------------------------------------
// The data model, read once per cluster and kept for the page's life.

/** Clusters whose model is kept, at most (there are about 130). */
const MODELS_KEPT = 160;
const models = new Map<number, Promise<ModelCluster>>();

function model(id: number): Promise<ModelCluster> {
  let m = models.get(id);
  if (!m) {
    if (models.size >= MODELS_KEPT) models.clear();
    m = api.cluster(id);
    m.catch(() => models.delete(id));
    models.set(id, m);
  }
  return m;
}

function useModel(id: number, on: boolean): ModelCluster | null | 'error' {
  const [m, setM] = useState<ModelCluster | null | 'error'>(null);
  useEffect(() => {
    if (!on) return;
    let alive = true;
    model(id).then(
      (x) => alive && setM(x),
      () => alive && setM('error'),
    );
    return () => {
      alive = false;
    };
  }, [id, on]);
  return m;
}

// ---------------------------------------------------------------------------------------------
// Values

const GLOBAL_FIRST = 0xfff8;
const FEATURE_MAP = 0xfffc;
const ACCEPTED_COMMANDS = 0xfff9;

export function Value({ v }: { v: unknown }) {
  if (isLong(v)) {
    const n = Array.isArray(v) ? tn('adv.items', v.length) : null;
    return (
      <details class="value-long">
        <summary>
          <code>{n ?? compact(v, 60)}</code>
        </summary>
        <pre>{pretty(v)}</pre>
      </details>
    );
  }
  return <code class={v === null ? 'value-null' : undefined}>{compact(v)}</code>;
}

/** Turns what was typed for an attribute back into its JSON value. */
function parseInput(text: string, like: unknown): unknown {
  if (typeof like === 'string') return text;
  return JSON.parse(text);
}

function AttrEditor({ node, ep, cluster, a, onDone }: { node: NodeSummary; ep: number; cluster: number; a: AttributeEntry; onDone: () => void }) {
  const id = useId('w');
  const asText = typeof a.value === 'string';
  const asBool = typeof a.value === 'boolean';
  const [text, setText] = useState(asText ? (a.value as string) : JSON.stringify(a.value));
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const save = async (e: Event) => {
    e.preventDefault();
    let value: unknown;
    try {
      value = asBool ? text === 'true' : parseInput(text, a.value);
    } catch {
      setError(t('adv.json_bad'));
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const r = await api.write(node.node_id, `${ep}/${cluster}/${a.id}`, value);
      const bad = r.find((x) => x.Status !== 0);
      if (bad) {
        setError(t('error.write_status', { status: `0x${bad.Status.toString(16).padStart(2, '0')}` }));
        return;
      }
      setAttribute(node.node_id, ep, cluster, a.id, value);
      toast.ok(t('adv.written', { name: a.name ?? hex(a.id) }));
      onDone();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };
  const multiline = !asText && !asBool && (typeof a.value === 'object' && a.value !== null);
  return (
    <form class="attr-edit" onSubmit={save}>
      <label for={id} class="sr-only">
        {t('adv.new_value', { name: a.name ?? hex(a.id) })}
      </label>
      {asBool ? (
        <select id={id} value={text} onChange={(e) => setText(e.currentTarget.value)}>
          <option value="true">true</option>
          <option value="false">false</option>
        </select>
      ) : multiline ? (
        <textarea id={id} class="mono" rows={4} value={text} spellcheck={false} onInput={(e) => setText(e.currentTarget.value)} />
      ) : (
        <input id={id} class="mono" value={text} spellcheck={false} onInput={(e) => setText(e.currentTarget.value)} />
      )}
      <button type="submit" class="btn btn-sm btn-primary" disabled={busy}>
        {busy ? <Spinner size={14} /> : <Icon name="check" size={16} />}
        <span>{t('adv.write')}</span>
      </button>
      <button type="button" class="btn btn-sm" onClick={onDone}>
        {t('action.cancel')}
      </button>
      {!asText && !asBool && <p class="hint">{t('adv.json_hint')}</p>}
      {error && (
        <p class="field-error" role="alert">
          {error}
        </p>
      )}
    </form>
  );
}

function features(v: unknown, m: ModelCluster | null | 'error'): string | null {
  if (typeof v !== 'number' || !m || m === 'error' || !m.features.length) return null;
  const on = m.features.filter((f) => v & (1 << f.bit)).map((f) => f.name);
  return on.length ? on.join(', ') : t('adv.no_features');
}

function Attributes({ node, ep, c, m }: { node: NodeSummary; ep: number; c: ClusterAttributes; m: ModelCluster | null | 'error' }) {
  const [editing, setEditing] = useState<number | null>(null);
  const list = Object.values(c.attributes).sort((a, b) => a.id - b.id);
  if (!list.length) return <p class="muted small">{t('adv.no_attributes')}</p>;
  return (
    <table class="attrs">
      <thead>
        <tr>
          <th scope="col">{t('adv.attribute')}</th>
          <th scope="col">{t('adv.value')}</th>
          <th scope="col">
            <span class="sr-only">{t('adv.actions')}</span>
          </th>
        </tr>
      </thead>
      <tbody>
        {list.map((a) => {
          const f = a.id === FEATURE_MAP ? features(a.value, m) : null;
          return (
            <tr key={a.id} class={a.id >= GLOBAL_FIRST ? 'global' : undefined}>
              <th scope="row">
                <span class="attr-name">{a.name ?? t('adv.unknown_attribute')}</span>
                <span class="mono muted small">{hex(a.id)}</span>
              </th>
              <td>
                {editing === a.id ? (
                  <AttrEditor node={node} ep={ep} cluster={c.id} a={a} onDone={() => setEditing(null)} />
                ) : (
                  <>
                    <Value v={a.value} />
                    {f && <div class="muted small">{f}</div>}
                  </>
                )}
              </td>
              <td class="attr-actions">
                {a.writable && editing !== a.id && (
                  <button type="button" class="icon-btn" aria-label={t('adv.edit', { name: a.name ?? hex(a.id) })} title={t('adv.edit', { name: a.name ?? hex(a.id) })} onClick={() => setEditing(a.id)}>
                    <Icon name="edit" size={16} />
                  </button>
                )}
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

// ---------------------------------------------------------------------------------------------
// Commands

type FieldKind = 'bool' | 'int' | 'float' | 'string' | 'octets' | 'json';

const INT = /^(u?int\d+|percent|percent100ths|temperature|epoch_s|epoch_us|posix_ms|systime_us|systime_ms|elapsed_s|tod|date|node_id|fabric_id|fabric_idx|vendor_id|cluster_id|attrib_id|command_id|event_id|field_id|endpoint_no|group_id|devtype_id|event_no|data_ver|entry_idx|trans_id|action_id|amperage_ma|voltage_mv|power_mw|power_mva|power_mvar|energy_mwh|energy_mvah|energy_mvarh|money|status|priority|namespace|tag|semtag)$/;

/** How a field is typed in: by its model type's name (enums and bitmaps are numbers). */
function kindOf(f: ModelField): FieldKind {
  if (f.list) return 'json';
  if (f.type === 'bool') return 'bool';
  if (f.type === 'single' || f.type === 'double') return 'float';
  if (f.type === 'string') return 'string';
  if (f.type === 'octets') return 'octets';
  if (INT.test(f.type) || /(Enum|Bitmap)$/.test(f.type)) return 'int';
  return 'json';
}

function placeholder(k: FieldKind, f: ModelField): string {
  switch (k) {
    case 'int':
      return /Enum$/.test(f.type) ? t('adv.enum_hint') : '';
    case 'float':
      return '';
    case 'octets':
      return 'base64 / hex:0a0b';
    case 'json':
      return f.list ? '[]' : '{}';
    default:
      return '';
  }
}

/** A field's typed text as JSON, or an error. `undefined`: left out. */
function fieldValue(k: FieldKind, text: string, f: ModelField): { v?: unknown; error?: string } {
  const s = text.trim();
  if (s === '') {
    if (k === 'string' && !f.optional) return { v: '' };
    return f.optional ? {} : { error: t('adv.field_missing') };
  }
  switch (k) {
    case 'bool':
      return { v: s === 'true' };
    case 'int': {
      if (/^-?\d+$/.test(s)) return { v: Number.isSafeInteger(Number(s)) ? Number(s) : s };
      if (/^0x[0-9a-f]+$/i.test(s)) {
        const n = parseInt(s, 16);
        return { v: Number.isSafeInteger(n) ? n : s };
      }
      if (s.startsWith('[')) {
        try {
          return { v: JSON.parse(s) };
        } catch {
          return { error: t('adv.json_bad') };
        }
      }
      // An enum's value by name.
      return /^[A-Za-z_][\w]*$/.test(s) ? { v: s } : { error: t('adv.int_bad') };
    }
    case 'float': {
      const n = Number(s);
      return Number.isFinite(n) ? { v: n } : { error: t('adv.float_bad') };
    }
    case 'string':
    case 'octets':
      return { v: text };
    case 'json':
      try {
        return { v: JSON.parse(s) };
      } catch {
        return { error: t('adv.json_bad') };
      }
  }
}

function CommandForm({ node, ep, cluster, cmd }: { node: NodeSummary; ep: number; cluster: number; cmd: ModelCommand }) {
  const [texts, setTexts] = useState<Record<string, string>>({});
  const [nulls, setNulls] = useState<Record<string, boolean>>({});
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{ ok: true; response: unknown } | { ok: false; error: string } | null>(null);
  const base = useId('cmd');
  const invoke = async (e: Event) => {
    e.preventDefault();
    const payload: Record<string, unknown> = {};
    const errs: Record<string, string> = {};
    for (const f of cmd.fields) {
      if (f.nullable && nulls[f.name]) {
        payload[f.name] = null;
        continue;
      }
      const k = kindOf(f);
      const r = fieldValue(k, texts[f.name] ?? (k === 'bool' && !f.optional ? 'false' : ''), f);
      if (r.error) errs[f.name] = r.error;
      else if (r.v !== undefined) payload[f.name] = r.v;
    }
    setErrors(errs);
    if (Object.keys(errs).length) return;
    setBusy(true);
    setResult(null);
    try {
      const r = await api.command(node.node_id, ep, cluster, cmd.name, payload);
      setResult({ ok: true, response: r.response });
    } catch (err) {
      setResult({ ok: false, error: errorText(err) });
    } finally {
      setBusy(false);
    }
  };
  return (
    <form class="cmd-form" onSubmit={invoke} noValidate>
      {cmd.fields.length === 0 && <p class="muted small">{t('adv.no_fields')}</p>}
      {cmd.fields.map((f) => {
        const k = kindOf(f);
        const id = `${base}-${f.tag}`;
        const isNull = !!nulls[f.name];
        const set = (v: string) => setTexts((old) => ({ ...old, [f.name]: v }));
        return (
          <div key={f.tag} class={`field field-cmd${errors[f.name] ? ' has-error' : ''}`}>
            <label for={id}>
              <span class="mono">{f.name}</span>
              <span class="type-hint">
                {f.list ? `list<${f.type}>` : f.type}
                {f.optional && ` · ${t('adv.optional')}`}
                {f.nullable && ` · ${t('adv.nullable')}`}
              </span>
            </label>
            <div class="field-cmd-row">
              {k === 'bool' ? (
                <select id={id} disabled={isNull} value={texts[f.name] ?? (f.optional ? '' : 'false')} onChange={(e) => set(e.currentTarget.value)}>
                  {f.optional && <option value="">{t('adv.left_out')}</option>}
                  <option value="false">false</option>
                  <option value="true">true</option>
                </select>
              ) : k === 'json' ? (
                <textarea id={id} class="mono" rows={2} disabled={isNull} placeholder={placeholder(k, f)} value={texts[f.name] ?? ''} spellcheck={false} onInput={(e) => set(e.currentTarget.value)} />
              ) : (
                <input
                  id={id}
                  class="mono"
                  disabled={isNull}
                  inputMode={k === 'int' && !/Enum$/.test(f.type) ? 'numeric' : k === 'float' ? 'decimal' : undefined}
                  placeholder={placeholder(k, f)}
                  value={texts[f.name] ?? ''}
                  spellcheck={false}
                  onInput={(e) => set(e.currentTarget.value)}
                />
              )}
              {f.nullable && (
                <label class="check">
                  <input type="checkbox" checked={isNull} onChange={(e) => {
                      const on = e.currentTarget.checked;
                      setNulls((old) => ({ ...old, [f.name]: on }));
                    }} />
                  <span>null</span>
                </label>
              )}
            </div>
            {errors[f.name] && (
              <p class="field-error" role="alert">
                {errors[f.name]}
              </p>
            )}
          </div>
        );
      })}
      <div class="form-actions">
        <button type="submit" class="btn btn-primary btn-sm" disabled={busy || !node.available}>
          {busy ? <Spinner size={14} /> : <Icon name="play" size={14} />}
          <span>{t('adv.invoke')}</span>
        </button>
        {cmd.timed && <span class="badge badge-info">{t('adv.timed')}</span>}
        {cmd.response && <span class="muted small">{t('adv.answers', { name: cmd.response })}</span>}
      </div>
      {result &&
        (result.ok ? (
          <div class="cmd-result" role="status">
            {result.response === null ? (
              <span class="ok-text">
                <Icon name="check" size={16} /> {t('adv.invoked')}
              </span>
            ) : (
              <pre>{pretty(result.response)}</pre>
            )}
          </div>
        ) : (
          <p class="field-error" role="alert">
            {result.error}
          </p>
        ))}
    </form>
  );
}

function Commands({ node, ep, c, m }: { node: NodeSummary; ep: number; c: ClusterAttributes | undefined; m: ModelCluster | null | 'error' }) {
  const [all, setAll] = useState(false);
  if (m === null) return <Spinner size={16} />;
  if (m === 'error') return <p class="muted small">{t('adv.model_failed')}</p>;
  if (!m.commands.length) return <p class="muted small">{t('adv.no_commands')}</p>;
  const accepted = c?.attributes[ACCEPTED_COMMANDS]?.value;
  const ids = Array.isArray(accepted) ? new Set(accepted.map(Number)) : null;
  const shown = ids && !all ? m.commands.filter((x) => ids.has(x.id)) : m.commands;
  return (
    <div class="commands">
      {shown.map((cmd) => (
        <details key={cmd.id} class="cmd">
          <summary>
            <span class="mono">{cmd.name}</span>
            <span class="mono muted small">{hex(cmd.id, 2)}</span>
            {ids && !ids.has(cmd.id) && <span class="badge badge-off">{t('adv.not_accepted')}</span>}
          </summary>
          <CommandForm node={node} ep={ep} cluster={m.id} cmd={cmd} />
        </details>
      ))}
      {ids && m.commands.length > shown.length && (
        <button type="button" class="link-btn" onClick={() => setAll(true)}>
          {tn('adv.show_all_commands', m.commands.length)}
        </button>
      )}
      {ids && shown.length === 0 && !all && <p class="muted small">{t('adv.no_accepted')}</p>}
    </div>
  );
}

function ClusterPanel({ node, ep, id, name, c }: { node: NodeSummary; ep: number; id: number; name: string | null; c: ClusterAttributes | undefined }) {
  const [open, setOpen] = useState(false);
  const m = useModel(id, open);
  const count = c ? Object.keys(c.attributes).length : 0;
  return (
    <details class="cluster" onToggle={(e) => setOpen((e.currentTarget as HTMLDetailsElement).open)}>
      <summary>
        <span class="cluster-name">{name ?? c?.name ?? t('adv.unknown_cluster')}</span>
        <span class="mono muted small">{hex(id)}</span>
        <span class="muted small cluster-count">{tn('adv.attributes_n', count)}</span>
      </summary>
      {open && (
        <div class="cluster-body">
          {c ? <Attributes node={node} ep={ep} c={c} m={m} /> : <p class="muted small">{t('adv.no_attributes')}</p>}
          <h4 class="h4">{t('adv.commands')}</h4>
          <Commands node={node} ep={ep} c={c} m={m} />
        </div>
      )}
    </details>
  );
}

function EventLog({ node }: { node: NodeSummary }) {
  const l = liveOf(node.node_id);
  const list = l.events.value;
  const clusterName = useMemo(() => {
    const m = new Map<number, string>();
    for (const ep of node.endpoints) for (const c of ep.clusters) if (c.name) m.set(c.id, c.name);
    return m;
  }, [node]);
  return (
    <Section
      title={t('adv.events')}
      icon="list"
      actions={
        list.length > 0 && (
          <button type="button" class="btn btn-sm btn-ghost" onClick={() => (l.events.value = [])}>
            {t('action.clear')}
          </button>
        )
      }
    >
      {list.length === 0 ? (
        <p class="muted small">{t('adv.events_none')}</p>
      ) : (
        <ol class="events" aria-live="polite">
          {list.map((e) => (
            <li key={`${e.event_number}-${e.at}`} class="event">
              <span class="mono muted small">{clock(e.at)}</span>
              <span class="event-what">
                <strong>{e.name ?? hex(e.event_id, 2)}</strong>
                <span class="muted small">
                  {' '}
                  · {clusterName.get(e.cluster_id) ?? hex(e.cluster_id)} · {t('adv.endpoint_short', { n: e.endpoint_id })}
                </span>
              </span>
              {e.data !== null && e.data !== undefined && (
                <div class="event-data">
                  <Value v={e.data} />
                </div>
              )}
            </li>
          ))}
        </ol>
      )}
    </Section>
  );
}

export function Advanced({ node }: { node: NodeSummary }) {
  const tree = liveOf(node.node_id).tree.value;
  const eps = useMemo(() => {
    const ids = new Set<number>(node.endpoints.map((e) => e.id));
    for (const k of Object.keys(tree ?? {})) ids.add(Number(k));
    return [...ids].sort((a, b) => a - b);
  }, [node, tree]);
  if (!tree) return <Notice kind="info">{t('devices.reading')}</Notice>;
  return (
    <div class="advanced">
      {eps.map((e) => {
        const ep = node.endpoints.find((x) => x.id === e);
        const cached = tree[e] ?? {};
        const ids = new Set<number>([...(ep?.clusters.map((c) => c.id) ?? []), ...Object.keys(cached).map(Number)]);
        const clusters = [...ids].sort((a, b) => a - b);
        return (
          <Section key={e} title={t('adv.endpoint', { n: e })} icon="chip">
            {ep && ep.device_types.length > 0 && (
              <ul class="chips">
                {ep.device_types.map((d) => (
                  <li key={d.id} class="chip">
                    {d.name ?? t('adv.unknown_type')} <span class="mono muted">{hex(d.id)}</span> <span class="muted">{t('adv.revision', { n: d.revision })}</span>
                  </li>
                ))}
              </ul>
            )}
            <div class="clusters">
              {clusters.map((c) => (
                <ClusterPanel key={c} node={node} ep={e} id={c} name={ep?.clusters.find((x) => x.id === c)?.name ?? null} c={cached[c]} />
              ))}
            </div>
          </Section>
        );
      })}
      <EventLog node={node} />
    </div>
  );
}
