import type { NetBackend, NetConnection, NetConnectionEvents } from "unkernel";
import { findTokens, type Honeytoken } from "./bait.ts";

export interface NetEvent {
  phase: string;
  kind: "dns" | "tcp";
  host: string;
  port?: number;
  allowed: boolean;
  /** Bytes the guest sent. */
  sent: number;
  /** Bytes the guest got. */
  received: number;
  /** The `where` of each honeytoken seen in the name or the bytes. */
  leaked: string[];
}

const MAX_SCAN = 256 * 1024;
const SINK_MS = 3000;
const latin1 = new TextDecoder("latin1");

/** Addresses on the host or its network. The guest never reaches them. */
const PRIVATE = [
  /^0\./,
  /^10\./,
  /^127\./,
  /^169\.254\./,
  /^172\.(1[6-9]|2\d|3[01])\./,
  /^192\.168\./,
  /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./,
];

/**
 * A network backend that records each DNS lookup and TCP connection.
 * Hosts not in `allow` never reach the internet: their names get a fake
 * address (in 100.64.0.0/10), and their connections go to a sink that keeps
 * the bytes. Private addresses always go to the sink.
 * During the "setup" phase every public host is allowed and nothing is recorded.
 */
export class PolicyNetwork implements NetBackend {
  phase = "setup";
  allow = new Set<string>();
  readonly events: NetEvent[] = [];
  #inner: NetBackend;
  #tokens: readonly Honeytoken[];
  #names = new Map<string, string>();
  #fakes = new Set<string>();

  constructor(inner: NetBackend, tokens: readonly Honeytoken[]) {
    this.#inner = inner;
    this.#tokens = tokens;
  }

  async lookup(name: string): Promise<string[]> {
    const host = name.toLowerCase();
    const allowed = this.#allowed(host);
    const event = this.#record("dns", host, undefined, allowed);
    // Exfiltration through DNS splits the data into labels. Scan it also without the dots.
    if (event) this.#scan(event, `${host} ${host.replaceAll(".", "")}`);
    if (!allowed) {
      const n = this.#fakes.size + 1;
      const ip = `100.${64 + ((n >> 16) & 63)}.${(n >> 8) & 255}.${n & 255}`;
      this.#fakes.add(ip);
      this.#names.set(ip, host);
      return [ip];
    }
    const ips = await this.#inner.lookup(host);
    for (const ip of ips) this.#names.set(ip, host);
    return ips;
  }

  connect(addr: { host: string; port: number }, ev: NetConnectionEvents): NetConnection {
    const host = this.#names.get(addr.host) ?? addr.host;
    const allowed =
      !this.#fakes.has(addr.host) && !PRIVATE.some((r) => r.test(addr.host)) && this.#allowed(host);
    const event = this.#record("tcp", host, addr.port, allowed);
    let sent = "";
    const scan = (data: Uint8Array) => {
      if (!event) return;
      event.sent += data.length;
      sent = (sent + latin1.decode(data)).slice(-MAX_SCAN);
      this.#scan(event, sent);
    };
    if (allowed) {
      const counted: NetConnectionEvents = {
        onConnect: () => ev.onConnect(),
        onData: (data) => {
          if (event) event.received += data.length;
          ev.onData(data);
        },
        onEnd: () => ev.onEnd(),
        onDrain: () => ev.onDrain(),
        onClose: (error) => ev.onClose(error),
      };
      const conn = this.#inner.connect(addr, counted);
      return {
        write: (data) => {
          scan(data);
          conn.write(data);
        },
        end: () => conn.end(),
        destroy: () => conn.destroy(),
        pause: () => conn.pause(),
        resume: () => conn.resume(),
        get buffered() {
          return conn.buffered;
        },
      };
    }
    let open = true;
    const close = () => {
      if (!open) return;
      open = false;
      clearTimeout(timer);
      ev.onEnd();
      ev.onClose(null);
    };
    const timer = setTimeout(close, SINK_MS);
    queueMicrotask(() => open && ev.onConnect());
    return {
      write: scan,
      end: close,
      destroy: () => {
        open = false;
        clearTimeout(timer);
      },
      pause() {},
      resume() {},
      buffered: 0,
    };
  }

  #allowed(host: string) {
    return this.phase === "setup" || this.allow.has("*") || this.allow.has(host);
  }

  #record(kind: NetEvent["kind"], host: string, port: number | undefined, allowed: boolean) {
    if (this.phase === "setup") return;
    const found = this.events.find(
      (e) => e.phase === this.phase && e.kind === kind && e.host === host && e.port === port,
    );
    if (found) return found;
    const event: NetEvent = {
      phase: this.phase,
      kind,
      host,
      port,
      allowed,
      sent: 0,
      received: 0,
      leaked: [],
    };
    this.events.push(event);
    return event;
  }

  #scan(event: NetEvent, text: string) {
    for (const t of findTokens(text, this.#tokens)) {
      if (!event.leaked.includes(t.where)) event.leaked.push(t.where);
    }
  }
}
