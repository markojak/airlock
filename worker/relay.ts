import { connect } from "cloudflare:sockets";
import { DOWNLOAD_HOSTS } from "../src/core/scan.ts";

/**
 * A Wisp (version 1) relay for the guest in a browser, to the download hosts only.
 * The browser cannot open TCP connections, thus install scripts reach these hosts through here.
 */
const CONNECT = 1;
const DATA = 2;
const CONTINUE = 3;
const CLOSE = 4;
const BUFFER = 128;
const BLOCKED = 0x48;
const MAX_BYTES = 256 * 1024 * 1024;
const ALLOWED = new Set(DOWNLOAD_HOSTS);

function packet(type: number, id: number, payload: Uint8Array = new Uint8Array()) {
  const out = new Uint8Array(5 + payload.length);
  out[0] = type;
  new DataView(out.buffer).setUint32(1, id, true);
  out.set(payload, 5);
  return out;
}

const credit = () => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, BUFFER, true);
  return b;
};

export function relay(req: Request): Response {
  if (req.headers.get("upgrade") !== "websocket")
    return new Response("Use a WebSocket.", { status: 426 });
  const [client, server] = Object.values(new WebSocketPair()) as [WebSocket, WebSocket];
  server.accept();
  const streams = new Map<
    number,
    { writer: WritableStreamDefaultWriter<Uint8Array>; socket: Socket; got: number }
  >();
  const send = (type: number, id: number, payload?: Uint8Array) => {
    try {
      server.send(packet(type, id, payload));
    } catch {}
  };
  const close = (id: number, reason: number) => {
    const s = streams.get(id);
    streams.delete(id);
    s?.socket.close().catch(() => {});
    send(CLOSE, id, Uint8Array.of(reason));
  };
  send(CONTINUE, 0, credit());

  const handle = async (data: unknown) => {
    // Binary messages can arrive as an ArrayBuffer or as a Blob.
    if (typeof data === "string") return;
    const m = new Uint8Array(
      data instanceof Blob ? await data.arrayBuffer() : (data as ArrayBuffer),
    );
    if (m.length < 5) return;
    const view = new DataView(m.buffer, m.byteOffset, m.byteLength);
    const id = view.getUint32(1, true);
    if (m[0] === CONNECT && m.length >= 8) {
      const port = view.getUint16(6, true);
      const host = new TextDecoder().decode(m.subarray(8)).toLowerCase();
      if (m[5] !== 1 || !ALLOWED.has(host) || (port !== 443 && port !== 80))
        return close(id, BLOCKED);
      const socket = connect({ hostname: host, port });
      const s = { socket, writer: socket.writable.getWriter(), got: 0 };
      streams.set(id, s);
      (async () => {
        const reader = socket.readable.getReader();
        for (;;) {
          const { value, done } = await reader.read();
          if (done || !streams.has(id)) break;
          s.got += value.length;
          if (s.got > MAX_BYTES) return close(id, BLOCKED);
          send(DATA, id, value);
        }
        if (streams.has(id)) close(id, 2);
      })().catch(() => streams.has(id) && close(id, 3));
    } else if (m[0] === DATA) {
      const s = streams.get(id);
      if (!s) return;
      await s.writer.write(m.slice(5)).catch(() => close(id, 3));
      send(CONTINUE, id, credit());
    } else if (m[0] === CLOSE) {
      const s = streams.get(id);
      streams.delete(id);
      s?.socket.close().catch(() => {});
    }
  };
  // Handle the messages one at a time, in order: a DATA packet must not pass its CONNECT packet.
  let queue = Promise.resolve();
  server.addEventListener("message", (event) => {
    queue = queue.then(() => handle(event.data)).catch(() => {});
  });
  server.addEventListener("close", () => {
    for (const id of [...streams.keys()]) close(id, 2);
  });
  return new Response(null, { status: 101, webSocket: client });
}
