// The app's state as signals: the session, the nodes and their cached attributes, the events
// connection; and how the events WebSocket keeps them current.
import { batch, signal, type Signal } from '@preact/signals';
import { api, ApiError, setCsrf, whenUnauthorized, type AttributeTree, type Info, type LogLine, type Network, type NodeId, type NodeSummary } from './api';
import { Events, type SocketState } from './events';

// ---------------------------------------------------------------------------------------------
// Session

export type Gate = 'loading' | 'setup' | 'sign_in' | 'ready' | 'unreachable';
export const gate = signal<Gate>('loading');
export const openAccess = signal(false);
/** Why the person is asked to sign in again (the session ended, the password changed). */
export const signInNote = signal<string | null>(null);

export async function checkSession() {
  try {
    const s = await api.session();
    openAccess.value = s.open_access;
    if (s.open_access || s.signed_in) {
      setCsrf(s.csrf);
      enter();
    } else {
      gate.value = s.password_set ? 'sign_in' : 'setup';
    }
  } catch (e) {
    gate.value = e instanceof ApiError && e.http === 0 ? 'unreachable' : 'sign_in';
  }
}

export function signedIn(csrf: string | null) {
  setCsrf(csrf);
  signInNote.value = null;
  enter();
}

function enter() {
  gate.value = 'ready';
  events.start();
  void loadNodes();
  void loadInfo();
  void loadNetworks();
}

export function signedOut(note: string | null = null) {
  events.stop();
  setCsrf(null);
  batch(() => {
    signInNote.value = note;
    gate.value = 'sign_in';
    nodes.value = new Map();
    nodesState.value = 'loading';
  });
  live.clear();
}

whenUnauthorized(() => {
  if (gate.value === 'ready' && !openAccess.value) signedOut('session_ended');
});

// ---------------------------------------------------------------------------------------------
// Nodes

/** The nodes by id (as text: some ids are larger than a JavaScript number). */
export const nodes = signal<Map<string, NodeSummary>>(new Map());
export const nodesState = signal<'loading' | 'ready' | 'error'>('loading');
export const info = signal<Info | null>(null);
/** mtsm's Matter networks (fabrics), the primary one first. */
export const networks = signal<Network[]>([]);

function setNetworks(list: Network[]) {
  networks.value = [...list].sort((a, b) => Number(b.primary) - Number(a.primary) || a.name.localeCompare(b.name));
}

export async function loadNetworks() {
  try {
    setNetworks(await api.networks());
  } catch {
    // the pages that need them say so
  }
}

/** A network by its id (any letter case). */
export function networkOf(id: string | null | undefined): Network | undefined {
  if (!id) return undefined;
  const k = id.toUpperCase();
  return networks.value.find((n) => n.id.toUpperCase() === k);
}

export interface NodeEvent {
  node_id: NodeId;
  endpoint_id: number;
  cluster_id: number;
  event_id: number;
  name: string | null;
  event_number: number | string;
  priority: number;
  timestamp: number | string;
  timestamp_type: number;
  data: unknown;
  /** When it arrived here. */
  at: number;
}

/** A node's attributes and recent events, each a signal so one node's changes re-render only
 * what shows that node. */
export interface Live {
  tree: Signal<AttributeTree | null>;
  /** When the device last reported (ms since 1970). */
  reportAt: Signal<number | null>;
  events: Signal<NodeEvent[]>;
  loading: boolean;
}

/** Events kept per node for the device page. */
export const EVENTS_KEPT = 100;
const live = new Map<string, Live>();

export function liveOf(id: NodeId): Live {
  const k = String(id);
  let l = live.get(k);
  if (!l) {
    l = { tree: signal(null), reportAt: signal(null), events: signal([]), loading: false };
    live.set(k, l);
  }
  return l;
}

function putNode(n: NodeSummary) {
  const m = new Map(nodes.value);
  m.set(String(n.node_id), n);
  nodes.value = m;
  if (n.last_report_s !== null) liveOf(n.node_id).reportAt.value = Date.now() - n.last_report_s * 1000;
}

export { putNode as updateNode };

function dropNode(id: NodeId) {
  const m = new Map(nodes.value);
  m.delete(String(id));
  nodes.value = m;
  live.delete(String(id));
}

export { dropNode as forgetNode };

/** Attribute reads at once, at most (a home has tens of nodes; their caches are read on load). */
const PARALLEL_READS = 3;
let queue: string[] = [];
let reading = 0;

function pump() {
  while (reading < PARALLEL_READS && queue.length) {
    const id = queue.shift() as string;
    reading++;
    void api
      .attributes(id)
      .then((tree) => {
        if (nodes.value.has(id)) liveOf(id).tree.value = tree;
      })
      .catch(() => {
        // shown as no values; the next change of the node reads again
      })
      .finally(() => {
        liveOf(id).loading = false;
        reading--;
        pump();
      });
  }
}

export function loadAttributes(id: NodeId) {
  const k = String(id);
  const l = liveOf(k);
  if (l.loading) return;
  l.loading = true;
  queue.push(k);
  pump();
}

let loadingNodes: Promise<void> | null = null;

export function loadNodes(): Promise<void> {
  if (loadingNodes) return loadingNodes;
  loadingNodes = (async () => {
    try {
      const list = await api.nodes();
      const m = new Map<string, NodeSummary>();
      for (const n of list) m.set(String(n.node_id), n);
      batch(() => {
        nodes.value = m;
        nodesState.value = 'ready';
        for (const n of list) {
          if (n.last_report_s !== null) liveOf(n.node_id).reportAt.value = Date.now() - n.last_report_s * 1000;
        }
      });
      for (const k of [...live.keys()]) if (!m.has(k)) live.delete(k);
      queue = [];
      for (const n of list) loadAttributes(n.node_id);
    } catch {
      if (nodesState.value !== 'ready') nodesState.value = 'error';
    } finally {
      loadingNodes = null;
    }
  })();
  return loadingNodes;
}

export async function loadInfo() {
  try {
    info.value = await api.info();
  } catch {
    // the System page says so
  }
}

/** Sets one attribute's value in a node's cache (from an event, or a person's change). */
export function setAttribute(id: NodeId, ep: number, cluster: number, attribute: number, value: unknown) {
  const l = liveOf(id);
  const tree = l.tree.value;
  if (!tree) return;
  const e = tree[ep] ?? {};
  const c = e[cluster] ?? { id: cluster, name: null, attributes: {} };
  const old = c.attributes[attribute];
  const next: AttributeTree = {
    ...tree,
    [ep]: {
      ...e,
      [cluster]: { ...c, attributes: { ...c.attributes, [attribute]: { id: attribute, name: old?.name ?? null, writable: old?.writable ?? null, value } } },
    },
  };
  l.tree.value = next;
}

// ---------------------------------------------------------------------------------------------
// Events

export const socket = signal<SocketState>('idle');
/** The step of the commissioning running now, as the events tell it. */
export const commissioningStep = signal<string | null>(null);
/** The settings changed in a way that needs a restart. */
export const restartNeeded = signal(false);

const logListeners = new Set<(l: LogLine) => void>();

/** Receives log lines while `f` is registered; returns the function that stops it. */
export function followLogs(f: (l: LogLine) => void): () => void {
  logListeners.add(f);
  if (logListeners.size === 1) events.followLogs(true);
  return () => {
    logListeners.delete(f);
    if (!logListeners.size) events.followLogs(false);
  };
}

const credentialListeners = new Set<() => void>();
export function onCredentials(f: () => void): () => void {
  credentialListeners.add(f);
  return () => credentialListeners.delete(f);
}

function message(m: Record<string, unknown>) {
  switch (m.type) {
    case 'node_added':
    case 'node_updated': {
      const n = m.node as NodeSummary | undefined;
      if (!n) return;
      const isNew = !nodes.value.has(String(n.node_id));
      putNode(n);
      if (isNew || m.type === 'node_updated') loadAttributes(n.node_id);
      return;
    }
    case 'node_removed':
      dropNode(m.node_id as NodeId);
      return;
    case 'availability': {
      const n = m.node as NodeSummary | null | undefined;
      if (n) putNode(n);
      else {
        const old = nodes.value.get(String(m.node_id));
        if (old) putNode({ ...old, available: !!m.available });
      }
      return;
    }
    case 'attribute': {
      const id = m.node_id as NodeId;
      setAttribute(id, m.endpoint as number, m.cluster as number, m.attribute as number, m.value);
      liveOf(id).reportAt.value = Date.now();
      return;
    }
    case 'event': {
      const l = liveOf(m.node_id as NodeId);
      const e = { ...(m as unknown as NodeEvent), at: Date.now() };
      l.events.value = [e, ...l.events.value].slice(0, EVENTS_KEPT);
      l.reportAt.value = Date.now();
      return;
    }
    case 'endpoint_added':
    case 'endpoint_removed':
      // node_updated follows with the new summary.
      return;
    case 'commissioning':
      commissioningStep.value = typeof m.step === 'string' ? m.step : null;
      return;
    case 'credentials':
      for (const f of credentialListeners) f();
      return;
    case 'resync':
      void loadNodes();
      return;
    case 'log':
      for (const f of logListeners) f(m.line as LogLine);
      return;
    case 'hello':
      if (Array.isArray(m.networks)) setNetworks(m.networks as Network[]);
      return;
    case 'networks':
      if (Array.isArray(m.networks)) setNetworks(m.networks as Network[]);
      return;
  }
}

export const events = new Events({
  message,
  state: (s) => {
    socket.value = s;
  },
  reopened: () => {
    void loadNodes();
  },
  failed: () => {
    // The session may have ended (a restart signs everyone out): ask.
    if (gate.value === 'ready' && !openAccess.value) {
      api.session().then(
        (s) => {
          if (!s.signed_in && !s.open_access) signedOut('session_ended');
        },
        () => {},
      );
    }
  },
});

// ---------------------------------------------------------------------------------------------
// Restarting

export const restarting = signal(false);

/** Waits until mtsm answers again after a restart, then loads the page again. */
export async function waitForRestart() {
  restarting.value = true;
  events.stop();
  const started = Date.now();
  let down = false;
  const pause = () => new Promise((r) => setTimeout(r, 1500));
  await pause();
  while (Date.now() - started < 120_000) {
    try {
      const h = await api.health();
      // Up again: it was seen down, or it has run for less time than we waited.
      if (down || h.uptime_s * 1000 < Date.now() - started) {
        location.reload();
        return;
      }
    } catch {
      down = true;
    }
    await pause();
  }
  location.reload();
}
