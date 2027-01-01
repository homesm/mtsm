// The events WebSocket (/api/v1/ws). This module keeps one socket open while the person is
// signed in and passes the messages on; a closed socket is opened again with growing pauses
// (1 s to 30 s, with jitter), at once when the browser comes back online or the tab is shown.
import { eventsUrl, parseJson } from './api';

export type SocketState = 'idle' | 'connecting' | 'open' | 'closed';

export interface Handlers {
  message(m: Record<string, unknown>): void;
  state(s: SocketState): void;
  /** Opened again after it had been open before: events may have been missed. */
  reopened(): void;
  /** Could not open: mtsm is down, or the session ended. */
  failed(): void;
}

const BACKOFF_MIN = 1000;
const BACKOFF_MAX = 30_000;

export class Events {
  private ws: WebSocket | undefined;
  private attempt = 0;
  private timer: ReturnType<typeof setTimeout> | undefined;
  private running = false;
  private wasOpen = false;
  private logs = false;

  constructor(private readonly h: Handlers) {
    window.addEventListener('online', () => this.kick());
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'visible') this.kick();
    });
  }

  start() {
    if (this.running) return;
    this.running = true;
    this.connect();
  }

  stop() {
    this.running = false;
    this.wasOpen = false;
    clearTimeout(this.timer);
    const ws = this.ws;
    this.ws = undefined;
    ws?.close();
    this.h.state('idle');
  }

  /** Asks for (or stops) the log lines; kept across reconnects. */
  followLogs(on: boolean) {
    this.logs = on;
    this.send({ follow_logs: on });
  }

  private send(m: object) {
    if (this.ws?.readyState === WebSocket.OPEN) this.ws.send(JSON.stringify(m));
  }

  private kick() {
    if (!this.running || this.ws) return;
    clearTimeout(this.timer);
    this.attempt = 0;
    this.connect();
  }

  private connect() {
    this.h.state('connecting');
    let ws: WebSocket;
    try {
      ws = new WebSocket(eventsUrl());
    } catch {
      this.retry();
      return;
    }
    this.ws = ws;
    let opened = false;
    ws.onopen = () => {
      opened = true;
      this.attempt = 0;
      this.h.state('open');
      if (this.logs) this.send({ follow_logs: true });
      if (this.wasOpen) this.h.reopened();
      this.wasOpen = true;
    };
    ws.onmessage = (e) => {
      if (typeof e.data !== 'string') return;
      try {
        const m = parseJson(e.data);
        if (m && typeof m === 'object') this.h.message(m as Record<string, unknown>);
      } catch {
        // not JSON: ignored
      }
    };
    ws.onclose = () => {
      if (this.ws !== ws) return;
      this.ws = undefined;
      if (!this.running) return;
      this.h.state('closed');
      if (!opened) this.h.failed();
      this.retry();
    };
  }

  private retry() {
    if (!this.running) return;
    const base = Math.min(BACKOFF_MAX, BACKOFF_MIN * 2 ** this.attempt);
    this.attempt++;
    this.timer = setTimeout(() => this.connect(), base / 2 + Math.random() * (base / 2));
  }
}
