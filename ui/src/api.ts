// The HTTP API of mtsm (docs/api.md) as the UI uses it. Every request goes through `request`:
// it sends the session's CSRF token on every change, turns the API's error shape into an
// ApiError, and reports a 401 (the session ended) to the app.

/** A node id: a number, or text when it does not fit a JavaScript number (see `parseJson`). */
export type NodeId = number | string;
/** A 64-bit number from the API: text when it does not fit a JavaScript number. */
export type U64 = number | string;

export interface DeviceType {
  id: number;
  revision: number;
  name: string | null;
}

export interface ClusterRef {
  id: number;
  name: string | null;
}

export interface Endpoint {
  id: number;
  device_types: DeviceType[];
  clusters: ClusterRef[];
}

export type NodeState = 'connecting' | 'subscribing' | 'online' | 'waiting';

export interface NodeSummary {
  node_id: NodeId;
  /** The network (fabric) the node is in: its id, 16 hex digits. */
  network: string;
  name: string | null;
  custom_name: string | null;
  node_label: string | null;
  available: boolean;
  state: NodeState;
  vendor_id: number | null;
  vendor_name: string | null;
  product_id: number | null;
  product_name: string | null;
  serial_number: string | null;
  unique_id: string | null;
  software_version: string | null;
  hardware_version: string | null;
  is_bridge: boolean;
  parts: number;
  endpoints: Endpoint[];
  addresses: string[];
  commissioned_at: string;
  last_interview: string;
  attestation_notes: string[];
  subscription_max_interval_s: number | null;
  last_report_s: number | null;
  failures: number;
  last_error: string | null;
  attributes_cached: number;
}

export interface AttributeEntry {
  id: number;
  name: string | null;
  value: unknown;
  writable: boolean | null;
}

export interface ClusterAttributes {
  id: number;
  name: string | null;
  attributes: Record<string, AttributeEntry>;
}

/** `GET /nodes/{id}/attributes`: endpoint → cluster → attribute, by decimal id. */
export type AttributeTree = Record<string, Record<string, ClusterAttributes>>;

export interface Session {
  signed_in: boolean;
  csrf: string | null;
  open_access: boolean;
  password_set: boolean;
}

/** A Matter network: one fabric of mtsm's, with its own devices. */
export interface Network {
  /** 16 hex digits (the compressed fabric id). */
  id: string;
  /** 16 hex digits. */
  fabric_id: string;
  name: string;
  /** The fabric label the devices show for it. */
  label: string;
  vendor_id: number;
  controller_node_id: U64;
  nodes: number;
  online: number;
  primary: boolean;
  created_at: string;
}

/** GET /info: the Matter server's server info of the primary network, and mtsm's own. */
export interface Info {
  fabric_id: U64 | null;
  compressed_fabric_id: U64;
  fabric_label: string | null;
  networks: Network[];
  schema_version: number;
  min_supported_schema_version: number;
  sdk_version: string;
  wifi_credentials_set: boolean;
  thread_credentials_set: boolean;
  bluetooth_enabled: boolean;
  controller_node_id: U64 | null;
  version: string;
  uptime_s: number;
  udp_port: number;
  nodes: number;
  open_access: boolean;
  password_set: boolean;
  matter_server_ws: boolean;
}

export interface Health {
  state: string;
  nodes: number;
  online: number;
  uptime_s: number;
  memory: { rss_bytes: number; virtual_bytes: number } | null;
}

export interface Credentials {
  wifi_ssid: string | null;
  thread_dataset_set: boolean;
  thread_border_router: string;
}

export interface Discovered {
  instance_name: string;
  host_name: string | null;
  port: number;
  long_discriminator: number | null;
  vendor_id: number | null;
  product_id: number | null;
  commissioning_mode: number | null;
  device_type: number | null;
  device_name: string | null;
  pairing_instruction: string | null;
  pairing_hint: number | null;
  addresses: string[];
}

export interface ShareWindow {
  manual_code: string;
  qr_code: string;
  passcode: number;
  discriminator: number;
  timeout_s: number;
}

export interface Fabric {
  fabric_index: number;
  vendor_id: number | null;
  vendor_name: string | null;
  fabric_id: U64 | null;
  node_id: U64 | null;
  label: string | null;
  ours: boolean;
}

export interface ModelField {
  tag: number;
  name: string;
  type: string;
  list: boolean;
  nullable: boolean;
  optional: boolean;
}

export interface ModelCommand {
  id: number;
  name: string;
  timed: boolean;
  fields: ModelField[];
  response: string | null;
}

export interface ModelAttribute {
  id: number;
  name: string;
  type: string;
  list: boolean;
  nullable: boolean;
  writable: boolean;
  timed_write: boolean;
  fabric_scoped: boolean;
}

export interface ModelCluster {
  id: number;
  name: string;
  revision: number;
  features: { bit: number; code: string; name: string }[];
  attributes: ModelAttribute[];
  commands: ModelCommand[];
  events: { id: number; name: string; fields: ModelField[] }[];
}

export interface LogLine {
  seq: number;
  at_ms: number;
  level: 'error' | 'warn' | 'info' | 'debug' | 'trace';
  target: string;
  message: string;
}

export interface Settings {
  schema_version: number;
  data_dir: string;
  api: { listen: string; ui: boolean; matter_server: boolean; open_access: boolean };
  matter: {
    udp_port: number;
    interfaces: string[];
    fabric_label: string;
    vendor_id: number;
    attestation: 'warn' | 'strict';
    country: string;
    max_report_interval_s: number;
    bluetooth: boolean;
  };
  mqtt: {
    enabled: boolean;
    broker: string;
    username: string;
    password: string;
    client_id: string;
    base_topic: string;
    discovery: boolean;
    discovery_prefix: string;
    retain_state: boolean;
  };
  thread: { border_router: string };
  log: { level: string };
}

export type SettingsPatch = { [K in keyof Settings]?: Partial<Settings[K]> };

export interface ApiToken {
  name: string;
  created_ms: number;
}

export interface WriteStatus {
  Path: { EndpointId: number | null; ClusterId: number | null; AttributeId: number | null };
  Status: number;
}

export interface CommissionRequest {
  code: string;
  name?: string;
  network_only?: boolean;
  wifi_ssid?: string;
  wifi_password?: string;
  thread_dataset?: string;
  /** The network to add it to (its id); the primary one when left out. */
  network?: string;
}

// ---------------------------------------------------------------------------------------------

export class ApiError extends Error {
  constructor(
    message: string,
    /** The HTTP status; 0 when mtsm could not be reached. */
    readonly http: number,
    /** The Matter server error code (1 commissioning failed, 3 not reachable, 5 no node, …). */
    readonly code?: number,
    /** The interaction model status a device answered, and its name. */
    readonly status?: number,
    readonly statusName?: string,
  ) {
    super(message);
  }
}

const BASE = '/api/v1';
let csrf: string | null = null;
let onUnauthorized: (() => void) | undefined;

export function setCsrf(token: string | null) {
  csrf = token;
}

/** Called when a request answers 401: the session ended. */
export function whenUnauthorized(f: () => void) {
  onUnauthorized = f;
}

const NUMBER = /"(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;

/** JSON.parse, except that integers too large for a JavaScript number (64-bit fabric ids,
 * node ids, event numbers) are kept exactly, as text. */
export function parseJson(text: string): unknown {
  const fixed = text.replace(NUMBER, (m) => {
    if (m.length < 16 || m.charCodeAt(0) === 34 || /[.eE]/.test(m) || Number.isSafeInteger(Number(m))) return m;
    return `"${m}"`;
  });
  return JSON.parse(fixed);
}

interface ErrorBody {
  error?: string;
  code?: number;
  status?: number;
  status_name?: string;
}

type Body = object | ArrayBuffer | undefined;

async function send(method: string, path: string, body?: Body, accept = 'application/json'): Promise<Response> {
  const headers: Record<string, string> = { Accept: accept };
  let payload: BodyInit | undefined;
  if (body instanceof ArrayBuffer) {
    headers['Content-Type'] = 'application/octet-stream';
    payload = body;
  } else if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    payload = JSON.stringify(body);
  }
  if (method !== 'GET' && csrf) headers['X-CSRF-Token'] = csrf;
  let r: Response;
  try {
    r = await fetch(BASE + path, { method, headers, body: payload, credentials: 'same-origin', cache: 'no-store' });
  } catch {
    throw new ApiError('', 0);
  }
  if (!r.ok) {
    let e: ErrorBody = {};
    try {
      e = parseJson(await r.text()) as ErrorBody;
    } catch {
      // not JSON: a proxy's page
    }
    if (r.status === 401 && !path.startsWith('/session')) onUnauthorized?.();
    throw new ApiError(e.error ?? r.statusText, r.status, e.code, e.status, e.status_name);
  }
  return r;
}

async function request<T>(method: string, path: string, body?: Body): Promise<T> {
  const r = await send(method, path, body);
  const text = await r.text();
  return (text ? parseJson(text) : null) as T;
}

const get = <T>(path: string) => request<T>('GET', path);
const post = <T>(path: string, body?: Body) => request<T>('POST', path, body ?? {});
const put = <T>(path: string, body: Body) => request<T>('PUT', path, body);
const patch = <T>(path: string, body: Body) => request<T>('PATCH', path, body);
const del = <T>(path: string) => request<T>('DELETE', path);

const n = (id: NodeId) => `/nodes/${encodeURIComponent(String(id))}`;

export const api = {
  session: () => get<Session>('/session'),
  signIn: (password: string) => post<{ signed_in: boolean; csrf: string }>('/session', { password }),
  setup: (code: string, password: string) => post<{ signed_in: boolean; csrf: string }>('/session/setup', { code, password }),
  signOut: () => del<{ signed_in: false }>('/session'),
  changePassword: (password: string) => post<{ changed: boolean }>('/password', { password }),

  info: () => get<Info>('/info'),
  health: () => get<Health>('/health'),

  nodes: () => get<NodeSummary[]>('/nodes'),
  node: (id: NodeId) => get<NodeSummary>(n(id)),
  rename: (id: NodeId, name: string | null) => patch<NodeSummary>(n(id), { name }),
  remove: (id: NodeId) => del<{ removed: boolean }>(n(id)),
  attributes: (id: NodeId) => get<AttributeTree>(`${n(id)}/attributes`),
  command: (id: NodeId, endpoint: number, cluster: number, command: string, payload: object = {}) =>
    post<{ response: unknown }>(`${n(id)}/command`, { endpoint, cluster, command, payload }),
  write: (id: NodeId, path: string, value: unknown) => post<WriteStatus[]>(`${n(id)}/write`, { path, value }),
  interview: (id: NodeId) => post<NodeSummary>(`${n(id)}/interview`),
  ping: (id: NodeId) => post<{ answered: boolean; ms: number }>(`${n(id)}/ping`),
  share: (id: NodeId, timeout_s?: number) => post<ShareWindow>(`${n(id)}/share`, timeout_s ? { timeout_s } : {}),
  fabrics: (id: NodeId) => get<Fabric[]>(`${n(id)}/fabrics`),
  removeFabric: (id: NodeId, index: number) => del<{ response: unknown }>(`${n(id)}/fabrics/${index}`),

  networks: () => get<Network[]>('/networks'),
  createNetwork: (name: string, label?: string) => post<Network>('/networks', { name, label }),
  updateNetwork: (id: string, change: { name?: string; label?: string }) => patch<Network>(`/networks/${encodeURIComponent(id)}`, change),
  removeNetwork: (id: string) => del<{ removed: boolean }>(`/networks/${encodeURIComponent(id)}`),

  commission: (req: CommissionRequest) => post<NodeSummary>('/commission', req),
  discover: () => get<Discovered[]>('/discover'),

  credentials: () => get<Credentials>('/credentials'),
  setWifi: (wifi_ssid: string, wifi_password: string) => put<Credentials>('/credentials', { wifi_ssid, wifi_password }),
  setThread: (thread_dataset: string) => put<Credentials>('/credentials', { thread_dataset }),
  clearCredentials: (which: 'wifi' | 'thread') => del<Credentials>(`/credentials?${which}=true`),
  fetchThread: () => post<Credentials>('/thread/fetch'),

  cluster: (id: number) => get<ModelCluster>(`/model/clusters/${id}`),
  logs: (after = 0, limit = 500) => get<LogLine[]>(`/logs?after=${after}&limit=${limit}`),

  settings: () => get<Settings>('/settings'),
  saveSettings: (p: SettingsPatch) => put<{ saved: boolean; restart_required: boolean }>('/settings', p),
  restart: () => post<{ restarting: boolean }>('/restart'),
  restore: (bytes: ArrayBuffer) => post<{ restored: boolean }>('/backup', bytes),
  backupUrl: `${BASE}/backup`,

  tokens: () => get<ApiToken[]>('/tokens'),
  createToken: (name: string) => post<{ name: string; token: string }>('/tokens', { name }),
  deleteToken: (name: string) => del<{ deleted: boolean }>(`/tokens/${encodeURIComponent(name)}`),

  /** The QR code of `text` as an SVG document. */
  qr: async (text: string) => (await send('POST', '/qr', { text }, 'image/svg+xml')).text(),
};

export const eventsUrl = () => `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}${BASE}/ws`;
