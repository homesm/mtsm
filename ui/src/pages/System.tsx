// System: what mtsm is and how it runs (version, uptime, fabric, memory), and its log, live.
import type { ComponentChildren } from 'preact';
import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import { api, type Health, type LogLine } from '../api';
import { Icon } from '../components/icons';
import { errorText } from '../components/toast';
import { confirm } from '../components/dialog';
import { ActionButton, Loading, Notice, Section, useId, useNow } from '../components/ui';
import { bytes, clock, dec, duration, hex } from '../format';
import { t, tn } from '../i18n';
import { followLogs, info, loadInfo, networks, restartNeeded, socket, waitForRestart } from '../state';

const LEVELS = ['error', 'warn', 'info', 'debug', 'trace'] as const;
type Level = (typeof LEVELS)[number];
/** Log lines kept in the page, at most. */
const LINES_KEPT = 2000;

function Info() {
  const [health, setHealth] = useState<Health | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [fetchedAt, setFetchedAt] = useState(Date.now());
  const now = useNow(1000);
  const load = async () => {
    try {
      const [h] = await Promise.all([api.health(), loadInfo()]);
      setHealth(h);
      setFetchedAt(Date.now());
      setError(null);
    } catch (e) {
      setError(errorText(e));
    }
  };
  useEffect(() => {
    void load();
  }, []);
  const i = info.value;
  if (error) return <Notice kind="error">{error}</Notice>;
  if (!i || !health) return <Loading />;
  const uptime = health.uptime_s + (now - fetchedAt) / 1000;
  const nets = networks.value.length ? networks.value : i.networks ?? [];
  const primary = nets.find((n) => n.primary);
  const rows: [string, ComponentChildren, boolean?][] = [
    [t('sys.version'), i.version],
    [t('sys.uptime'), duration(uptime)],
    [t('sys.nodes'), t('sys.nodes_value', { online: health.online, total: health.nodes })],
    [t('sys.memory'), health.memory ? t('sys.memory_value', { rss: bytes(health.memory.rss_bytes), virt: bytes(health.memory.virtual_bytes) }) : t('sys.memory_none')],
    [t('sys.networks'), nets.length ? `${nets.length} (${t('sys.primary_is', { name: primary?.name ?? '—' })})` : '—'],
    [t('sys.fabric_id'), primary ? `0x${primary.fabric_id}` : hex(i.fabric_id, 16), true],
    [t('sys.compressed_fabric_id'), primary ? `0x${primary.id}` : hex(i.compressed_fabric_id, 16), true],
    [t('sys.controller_node_id'), `${dec(i.controller_node_id)} (${hex(i.controller_node_id, 16)})`, true],
    [t('sys.fabric_label'), primary?.label ?? i.fabric_label],
    [t('sys.vendor_id'), hex(primary?.vendor_id ?? null), true],
    [t('sys.udp_port'), String(i.udp_port), true],
    [t('sys.bluetooth'), i.bluetooth_enabled ? t('common.yes') : t('common.no')],
    [t('sys.ha_ws'), i.matter_server_ws ? t('common.on') : t('common.off')],
    [t('sys.schema'), `${i.schema_version} (${t('sys.schema_min', { n: i.min_supported_schema_version })})`],
  ];
  return (
    <dl class="details">
      {rows.map(([k, v, mono]) => (
        <div class="detail" key={k}>
          <dt>{k}</dt>
          <dd class={mono ? 'mono' : undefined}>{v}</dd>
        </div>
      ))}
    </dl>
  );
}

function Logs() {
  const [lines, setLines] = useState<LogLine[]>([]);
  const [loading, setLoading] = useState(true);
  const [level, setLevel] = useState<Level>('info');
  const [query, setQuery] = useState('');
  const [paused, setPaused] = useState(false);
  const [held, setHeld] = useState(0);
  const box = useRef<HTMLDivElement>(null);
  const atBottom = useRef(true);
  const pausedRef = useRef(false);
  const heldLines = useRef<LogLine[]>([]);
  const lastSeq = useRef(0);
  const levelId = useId('lvl');

  const add = (more: LogLine[]) => {
    const fresh = more.filter((l) => l.seq > lastSeq.current);
    if (!fresh.length) return;
    lastSeq.current = fresh[fresh.length - 1]?.seq ?? lastSeq.current;
    setLines((old) => {
      const all = old.concat(fresh);
      return all.length > LINES_KEPT ? all.slice(all.length - LINES_KEPT) : all;
    });
  };

  useEffect(() => {
    let alive = true;
    api
      .logs(0, 500)
      .then((l) => alive && add(l))
      .catch(() => {})
      .finally(() => alive && setLoading(false));
    const stop = followLogs((l) => {
      if (pausedRef.current) {
        heldLines.current.push(l);
        if (heldLines.current.length > LINES_KEPT) heldLines.current.shift();
        setHeld(heldLines.current.length);
      } else add([l]);
    });
    return () => {
      alive = false;
      stop();
    };
  }, []);

  // After the socket comes back, the lines missed meanwhile.
  const s = socket.value;
  const wasOpen = useRef(s === 'open');
  useEffect(() => {
    if (s === 'open' && !wasOpen.current && lastSeq.current) {
      api.logs(lastSeq.current, 500).then(add, () => {});
    }
    wasOpen.current = s === 'open';
  }, [s]);

  const shown = useMemo(() => {
    const max = LEVELS.indexOf(level);
    const q = query.trim().toLowerCase();
    return lines.filter((l) => LEVELS.indexOf(l.level) <= max && (!q || l.message.toLowerCase().includes(q) || l.target.toLowerCase().includes(q)));
  }, [lines, level, query]);

  useEffect(() => {
    const b = box.current;
    if (b && atBottom.current && !paused) b.scrollTop = b.scrollHeight;
  }, [shown, paused]);

  const togglePause = () => {
    const p = !paused;
    pausedRef.current = p;
    setPaused(p);
    if (!p) {
      add(heldLines.current);
      heldLines.current = [];
      setHeld(0);
    }
  };

  const download = () => {
    const text = lines.map((l) => `${new Date(l.at_ms).toISOString()} ${l.level.toUpperCase().padEnd(5)} ${l.target}: ${l.message}`).join('\n');
    const a = document.createElement('a');
    const url = URL.createObjectURL(new Blob([`${text}\n`], { type: 'text/plain' }));
    a.href = url;
    a.download = `mtsm-log-${new Date().toISOString().replace(/[:.]/g, '-')}.txt`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <div class="logs">
      <div class="logs-bar">
        <div class="field-inline">
          <label for={levelId}>{t('logs.level')}</label>
          <select id={levelId} value={level} onChange={(e) => setLevel(e.currentTarget.value as Level)}>
            {LEVELS.map((l) => (
              <option key={l} value={l}>
                {t(`logs.level_${l}`)}
              </option>
            ))}
          </select>
        </div>
        <div class="search">
          <Icon name="search" size={18} />
          <input type="search" value={query} placeholder={t('logs.filter')} aria-label={t('logs.filter')} onInput={(e) => setQuery(e.currentTarget.value)} />
        </div>
        <div class="btn-row">
          <button type="button" class="btn btn-sm" aria-pressed={paused} onClick={togglePause}>
            <Icon name={paused ? 'play' : 'pause'} size={16} />
            <span>{paused ? (held ? tn('logs.resume_n', held) : t('logs.resume')) : t('logs.pause')}</span>
          </button>
          <button type="button" class="btn btn-sm" onClick={() => setLines([])}>
            <Icon name="x" size={16} />
            <span>{t('action.clear')}</span>
          </button>
          <button type="button" class="btn btn-sm" onClick={download} disabled={!lines.length}>
            <Icon name="download" size={16} />
            <span>{t('logs.download')}</span>
          </button>
        </div>
      </div>
      <div
        class="log-box"
        ref={box}
        role="log"
        aria-label={t('logs.title')}
        tabIndex={0}
        onScroll={(e) => {
          const b = e.currentTarget;
          atBottom.current = b.scrollHeight - b.scrollTop - b.clientHeight < 24;
        }}
      >
        {loading && <Loading />}
        {!loading && shown.length === 0 && <p class="muted">{lines.length ? t('logs.none_match') : t('logs.none')}</p>}
        {shown.map((l) => (
          <div key={l.seq} class={`log-line lv-${l.level}`}>
            <span class="log-time">{clock(l.at_ms)}</span>
            <span class="log-level">{l.level}</span>
            <span class="log-target">{l.target}</span>
            <span class="log-msg">{l.message}</span>
          </div>
        ))}
      </div>
      <p class="hint">{t('logs.kept', { n: LINES_KEPT })}</p>
    </div>
  );
}

export function SystemPage() {
  useEffect(() => {
    document.title = `${t('nav.system')} · mtsm`;
  }, []);
  return (
    <div class="page">
      <header class="page-head">
        <h1>{t('sys.title')}</h1>
        <div class="page-actions">
          <ActionButton
            icon="refresh"
            action={async () => {
              if (!(await confirm({ title: t('sys.restart_title'), body: t('sys.restart_text'), confirm: t('sys.restart') }))) return;
              await api.restart();
              restartNeeded.value = false;
              await waitForRestart();
            }}
          >
            {t('sys.restart')}
          </ActionButton>
        </div>
      </header>
      <div class="stack">
        <Section title={t('sys.info')} icon="info">
          <Info />
        </Section>
        <Section title={t('logs.title')} icon="list">
          <Logs />
        </Section>
      </div>
    </div>
  );
}
