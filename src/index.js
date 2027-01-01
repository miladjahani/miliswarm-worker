// MiLi-Swarm v1.0 Edge Binary Channel Runtime (Cloudflare Workers)
// Zero external dependencies, WebCrypto native, Direct-First + Fallback Dialer.

import { connect } from 'cloudflare:sockets';
import { b64UrlDecodeAny, createHeadMasker, verifyFastPathEarlyData } from './fastpath.js';
import { handleH2StreamRequest, handleXhttpStreamRequest } from './h2stream.js';
import {
  CAPS,
  CMD,
  CTRL_SUB,
  FIRST_DATA_MASK_BYTES,
  FLAGS,
  INITIAL_STREAM_WINDOW,
  MAX_ACTIVE_STREAMS,
  MAX_CARRIER_WINDOW,
  PROTO,
  ROUTE_HINT,
  RST_ERR,
  WINDOW_UPDATE_THRESHOLD,
  buildServerPrologue,
  buildTelemetryBody,
  concatBytes,
  decodeOpenPayload,
  deriveMasterSecret,
  encodeFrame,
  extractStegoNonce,
  FrameDecoder,
  parseProxyHintBody,
  parseUUID,
  verifyClientPrologue,
} from './protocol.js';

// Bounded Anti-Replay Nonce Ring-Set per isolate
const REPLAY_CAP = 512;
const replaySet = new Set();
const replayQueue = [];

function recordNonceOnce(nonceKey) {
  if (replaySet.has(nonceKey)) return false;
  replaySet.add(nonceKey);
  replayQueue.push(nonceKey);
  if (replayQueue.length > REPLAY_CAP) {
    const oldest = replayQueue.shift();
    replaySet.delete(oldest);
  }
  return true;
}

function decoyResponse(pathname) {
  if (pathname.endsWith('.js') || pathname.endsWith('.mjs')) {
    return new Response(
      '/* runtime bundle v2.4.1 */\nexport const ready = true;\nexport const ts = ' + Date.now() + ';\n',
      {
        status: 200,
        headers: {
          'content-type': 'application/javascript; charset=utf-8',
          'cache-control': 'public, max-age=300',
        },
      },
    );
  }
  return new Response('<!doctype html><html><head><title>OK</title></head><body>Service Ready</body></html>', {
    status: 200,
    headers: { 'content-type': 'text/html; charset=utf-8' },
  });
}

function parseRelayEndpoint(raw) {
  if (!raw) return null;
  const trimmed = String(raw).trim();
  if (!trimmed) return null;
  const idx = trimmed.lastIndexOf(':');
  if (idx > 0 && !trimmed.endsWith(']')) {
    const port = parseInt(trimmed.slice(idx + 1), 10);
    if (port > 0 && port <= 65535) {
      return { host: trimmed.slice(0, idx), port };
    }
  }
  return { host: trimmed, port: 443 };
}

class BinaryChannelSession {
  constructor(ws, masterSecret, nonce, env) {
    this.ws = ws;
    this.masterSecret = masterSecret;
    this.nonce = nonce;
    this.env = env;

    this.authed = false;
    this.prologueBuf = new Uint8Array(0);
    this.keys = null;
    this.s2cMask = null;
    this.decoder = null;
    this.outFirstDataSet = new Set();

    this.streams = new Map();
    this.relayHints = [];
    this.defaultRelay = parseRelayEndpoint(env.FALLBACK_HOST || env.PROXY_IP || '');
    this.carrierSendWindow = MAX_CARRIER_WINDOW;
    this.draining = false;
    this.closed = false;

    // 3-Tier Priority Queues
    this.qP0 = [];
    this.qP1 = [];
    this.qP2 = [];
    this.flushing = false;

    // Serialize incoming message processing
    this.rxChain = Promise.resolve();
  }

  enqueueFrame(priority, streamId, cmd, flags, payload) {
    if (this.closed) return;
    const item = { streamId, cmd, flags, payload: payload || new Uint8Array(0) };
    if (priority === 0) this.qP0.push(item);
    else if (priority === 1) this.qP1.push(item);
    else this.qP2.push(item);
    if (!this.flushing) {
      this.flushing = true;
      queueMicrotask(() => this.flushLoop());
    }
  }

  async flushLoop() {
    try {
      while (!this.closed) {
        const next = this.qP0.shift() || this.qP1.shift() || this.qP2.shift();
        if (!next) break;
        const encoded = await encodeFrame(
          this.s2cMask,
          this.outFirstDataSet,
          next.streamId,
          next.cmd,
          next.flags,
          next.payload,
        );
        try {
          this.ws.send(encoded);
        } catch {
          this.closeAll();
          break;
        }
      }
    } finally {
      this.flushing = false;
      if (!this.closed && (this.qP0.length || this.qP1.length || this.qP2.length)) {
        this.flushing = true;
        queueMicrotask(() => this.flushLoop());
      }
    }
  }

  onMessage(data) {
    const chunk = data instanceof ArrayBuffer ? new Uint8Array(data) : new Uint8Array(data.buffer || data);
    this.rxChain = this.rxChain.then(() => this.processChunk(chunk)).catch(() => this.closeAll());
  }

  async processChunk(chunk) {
    if (this.closed) return;

    if (!this.authed) {
      this.prologueBuf = this.prologueBuf.length === 0 ? chunk : concatBytes(this.prologueBuf, chunk);
      if (this.prologueBuf.length < 20) return;

      const res = await verifyClientPrologue(this.masterSecret, this.nonce, this.prologueBuf);
      if (!res) {
        this.closeAll(1000);
        return;
      }
      if (res.incomplete) return;

      this.authed = true;
      this.keys = res.keys;
      this.s2cMask = res.s2cMask;
      this.decoder = new FrameDecoder(res.c2sMask);

      const serverCaps = CAPS.ZERO_RTT | CAPS.MORPH_HEAD;
      const softTTL = 30 + (this.nonce[0] % 16); // 30..45s
      const srvPrologue = await buildServerPrologue(this.keys, this.nonce, this.s2cMask, serverCaps, softTTL);
      this.ws.send(srvPrologue);

      const remainder = this.prologueBuf.slice(res.prologueLen);
      this.prologueBuf = new Uint8Array(0);
      if (remainder.length > 0) {
        this.decoder.push(remainder);
      }
    } else {
      this.decoder.push(chunk);
    }

    while (!this.closed) {
      const frame = await this.decoder.nextFrame();
      if (!frame) break;
      await this.dispatchFrame(frame);
    }
  }

  async dispatchFrame(frame) {
    const { streamId, cmd, payload } = frame;

    if (cmd === CMD.MORPH) return;

    if (streamId === 0 && cmd === CMD.CTRL) {
      this.handleControl(payload);
      return;
    }

    if (cmd === CMD.OPEN) {
      if (this.draining || this.streams.size >= MAX_ACTIVE_STREAMS) {
        this.enqueueFrame(0, 0, CMD.CTRL, 0, new Uint8Array([CTRL_SUB.DRAIN_NOW, 1, 0, 5]));
        this.enqueueFrame(0, streamId, CMD.RST, 0, new Uint8Array([RST_ERR.DRAINING_REJECT]));
        return;
      }
      this.openStream(streamId, payload);
      return;
    }

    const st = this.streams.get(streamId);
    if (!st) return;

    if (cmd === CMD.DATA) {
      st.lastActive = Date.now();
      // Copy payload only if needed for async write, then grant WINDOW_UPDATE strictly AFTER
      // the remote TCP socket accepts the write (prevents CF Worker WritableStream OOM / close 1006).
      const chunkCopy = new Uint8Array(payload);
      st.writeToRemote(chunkCopy, () => {
        if (st.closed || this.closed) return;
        st.recvConsumed += chunkCopy.length;
        if (st.recvConsumed >= WINDOW_UPDATE_THRESHOLD) {
          const inc = new Uint8Array(4);
          new DataView(inc.buffer).setUint32(0, st.recvConsumed, false);
          st.recvConsumed = 0;
          this.enqueueFrame(0, streamId, CMD.WINDOW_UPDATE, 0, inc);
        }
      });
    } else if (cmd === CMD.WINDOW_UPDATE && payload.length >= 4) {
      const inc = new DataView(payload.buffer, payload.byteOffset, 4).getUint32(0, false);
      st.sendWindow += inc;
      st.inFlight = Math.max(0, st.inFlight - inc);
      this.carrierSendWindow = Math.min(MAX_CARRIER_WINDOW, this.carrierSendWindow + inc);
      if (st.resumeRead) {
        const fn = st.resumeRead;
        st.resumeRead = null;
        fn();
      }
    } else if (cmd === CMD.FIN) {
      st.closeRemoteWrite();
    } else if (cmd === CMD.RST) {
      this.destroyStream(streamId);
    }
  }

  handleControl(payload) {
    if (payload.length < 1) return;
    const sub = payload[0];
    const body = payload.slice(1);

    if (sub === CTRL_SUB.PING && body.length === 8) {
      const pong = concatBytes(new Uint8Array([CTRL_SUB.PONG]), body);
      this.enqueueFrame(0, 0, CMD.CTRL, 0, pong);
    } else if (sub === CTRL_SUB.PROXY_HINT) {
      const parsed = parseProxyHintBody(body);
      if (parsed.length > 0) this.relayHints = parsed;
    }
  }

  async openStream(streamId, payload) {
    let spec;
    try {
      spec = decodeOpenPayload(payload);
    } catch {
      this.enqueueFrame(0, streamId, CMD.RST, 0, new Uint8Array([RST_ERR.DIAL_FAIL]));
      return;
    }

    if (spec.proto !== PROTO.TCP) {
      this.enqueueFrame(0, streamId, CMD.RST, 0, new Uint8Array([RST_ERR.DIAL_FAIL]));
      return;
    }

    const st = {
      id: streamId,
      socket: null,
      writer: null,
      reader: null,
      sendWindow: INITIAL_STREAM_WINDOW,
      inFlight: 0,
      recvConsumed: 0,
      resumeRead: null,
      pendingWrites: [],
      writeChain: Promise.resolve(),
      closed: false,
      lastActive: Date.now(),
      writeToRemote(data, onDone) {
        if (this.closed) return;
        if (this.writer) {
          this.writeChain = this.writeChain
            .then(() => (this.closed ? null : this.writer.write(data)))
            .then(() => { if (onDone) onDone(); })
            .catch(() => {});
        } else {
          this.pendingWrites.push({ data, onDone });
        }
      },
      closeRemoteWrite() {
        this.writeChain = this.writeChain
          .then(() => (this.writer ? this.writer.close().catch(() => {}) : null))
          .catch(() => {});
      },
    };
    this.streams.set(streamId, st);

    const t0 = Date.now();
    let egressMode = 0; // 0 = Direct, 1 = Fallback
    let socket = null;

    const tryDial = async (host, port) => {
      const s = connect({ hostname: host, port });
      await s.opened;
      return s;
    };

    const fallbackList = [...this.relayHints];
    if (this.defaultRelay) fallbackList.push(this.defaultRelay);

    try {
      if (spec.routeHint === ROUTE_HINT.FORCE_PROXY && fallbackList.length > 0) {
        egressMode = 1;
        socket = await tryDial(fallbackList[0].host, fallbackList[0].port);
      } else {
        // Direct-First core policy
        try {
          socket = await tryDial(spec.host, spec.port);
          egressMode = 0;
        } catch {
          if (spec.routeHint === ROUTE_HINT.FORCE_DIRECT || fallbackList.length === 0) {
            throw new Error('direct_failed');
          }
          let lastErr = null;
          for (const fb of fallbackList) {
            try {
              socket = await tryDial(fb.host, fb.port);
              egressMode = 1;
              lastErr = null;
              break;
            } catch (e) {
              lastErr = e;
            }
          }
          if (lastErr) throw lastErr;
        }
      }
    } catch {
      this.streams.delete(streamId);
      this.enqueueFrame(0, streamId, CMD.RST, 0, new Uint8Array([RST_ERR.DIAL_FAIL]));
      return;
    }

    if (st.closed || this.closed) {
      socket.close().catch(() => {});
      return;
    }

    st.socket = socket;
    st.writer = socket.writable.getWriter();
    st.reader = socket.readable.getReader();

    // Send 0-RTT InitData + any buffered writes immediately
    if (spec.initData.length > 0) {
      st.writer.write(spec.initData).catch(() => {});
    }
    for (const item of st.pendingWrites) {
      st.writeToRemote(item.data, item.onDone);
    }
    st.pendingWrites = [];

    // Emit lightweight telemetry on Stream 0
    if (this.streams.size <= 2 || egressMode === 1) {
      const dialRtt = Math.min(65535, Date.now() - t0);
      const telemetry = buildTelemetryBody(egressMode, dialRtt, this.streams.size, egressMode === 0 ? 95 : 80);
      this.enqueueFrame(0, 0, CMD.CTRL, 0, telemetry);
    }

    // Pump remote -> client with strict credit-based backpressure
    this.pumpRemote(st);
  }

  async pumpRemote(st) {
    try {
      while (!st.closed && !this.closed) {
        // Backpressure pause when credit window exhausted (prevents Worker OOM)
        while (st.sendWindow <= 0 && !st.closed && !this.closed) {
          await new Promise((resolve) => {
            st.resumeRead = resolve;
          });
        }
        if (st.closed || this.closed) break;

        const { done, value } = await st.reader.read();
        if (done) {
          this.enqueueFrame(0, st.id, CMD.FIN, 0);
          break;
        }
        if (!value || value.length === 0) continue;

        // Slice to max 16 KiB so bulk downloads never cause Head-of-Line blocking
        let offset = 0;
        while (offset < value.length && !st.closed && !this.closed) {
          const sliceLen = Math.min(16384, value.length - offset);
          const slice = value.subarray(offset, offset + sliceLen);
          offset += sliceLen;

          st.sendWindow -= sliceLen;
          st.inFlight += sliceLen;
          this.carrierSendWindow = Math.max(0, this.carrierSendWindow - sliceLen);

          const prio = sliceLen <= 1400 ? 1 : 2;
          this.enqueueFrame(prio, st.id, CMD.DATA, 0, slice);
        }
      }
    } catch {
      if (!st.closed && !this.closed) {
        this.enqueueFrame(0, st.id, CMD.RST, 0, new Uint8Array([RST_ERR.NORMAL]));
      }
    } finally {
      this.destroyStream(st.id);
    }
  }

  destroyStream(streamId) {
    const st = this.streams.get(streamId);
    if (!st) return;
    st.closed = true;
    this.streams.delete(streamId);
    if (st.inFlight > 0) {
      this.carrierSendWindow = Math.min(MAX_CARRIER_WINDOW, this.carrierSendWindow + st.inFlight);
      st.inFlight = 0;
    }
    if (st.resumeRead) {
      const fn = st.resumeRead;
      st.resumeRead = null;
      fn();
    }
    try {
      st.reader?.cancel().catch(() => {});
      st.writer?.close().catch(() => {});
      st.socket?.close().catch(() => {});
    } catch {}
  }

  closeAll(code = 1000) {
    if (this.closed) return;
    this.closed = true;
    for (const id of [...this.streams.keys()]) {
      this.destroyStream(id);
    }
    try {
      this.ws.close(code);
    } catch {}
  }
}

let cachedUUIDStr = null;
let cachedMasterSecret = null;

async function getMasterSecret(uuidStr) {
  if (cachedMasterSecret && cachedUUIDStr === uuidStr) return cachedMasterSecret;
  const uuidBytes = parseUUID(uuidStr);
  cachedMasterSecret = await deriveMasterSecret(uuidBytes);
  cachedUUIDStr = uuidStr;
  return cachedMasterSecret;
}


async function handleFastPathSession(ws, auth, env) {
  const { spec, c2sMask, s2cMask, ackTag } = auth;
  const maskIn = createHeadMasker(c2sMask);
  const maskOut = createHeadMasker(s2cMask);

  const fallbackList = [];
  const pushEndpoints = (raw) => {
    if (!raw) return;
    for (const part of String(raw).split(',')) {
      const ep = parseRelayEndpoint(part.trim());
      if (ep) fallbackList.push(ep);
    }
  };
  pushEndpoints(spec.proxyHint);
  pushEndpoints(env.FALLBACK_HOST || env.RELAY_HOST || '');

  let closed = false;
  let remoteSocket = null;
  let wsController = null;

  const cleanup = () => {
    if (closed) return;
    closed = true;
    try { wsController?.close(); } catch {}
    try { remoteSocket?.close().catch(() => {}); } catch {}
    try { ws.close(1000); } catch {}
  };

  // Capture WS uplink messages immediately into a native ReadableStream
  const wsReadable = new ReadableStream({
    start(controller) {
      wsController = controller;
      ws.addEventListener('message', (ev) => {
        if (closed) return;
        // Ignore Head-of-Flow Morphing decoy text frames (zero overhead on binary pipe)
        if (typeof ev.data === 'string') return;
        const raw = ev.data instanceof ArrayBuffer
          ? new Uint8Array(ev.data)
          : new Uint8Array(ev.data.buffer || ev.data);
        if (raw.length > 0) {
          try { controller.enqueue(raw); } catch {}
        }
      });
      ws.addEventListener('close', () => {
        try { controller.close(); } catch {}
        cleanup();
      });
      ws.addEventListener('error', () => {
        try { controller.close(); } catch {}
        cleanup();
      });
    },
    cancel() {
      cleanup();
    },
  });

  const tryDial = async (host, port) => {
    const s = connect({ hostname: host, port });
    await s.opened;
    return s;
  };

  try {
    if (spec.routeHint === ROUTE_HINT.FORCE_PROXY && fallbackList.length > 0) {
      let lastErr = null;
      for (const fb of fallbackList) {
        try {
          remoteSocket = await tryDial(fb.host, fb.port);
          lastErr = null;
          break;
        } catch (e) {
          lastErr = e;
        }
      }
      if (lastErr) {
        // Last resort: try direct if all relays failed
        remoteSocket = await tryDial(spec.host, spec.port);
      }
    } else {
      try {
        remoteSocket = await tryDial(spec.host, spec.port);
      } catch {
        if (spec.routeHint === ROUTE_HINT.FORCE_DIRECT || fallbackList.length === 0) {
          throw new Error('dial_failed');
        }
        let lastErr = null;
        for (const fb of fallbackList) {
          try {
            remoteSocket = await tryDial(fb.host, fb.port);
            lastErr = null;
            break;
          } catch (e) {
            lastErr = e;
          }
        }
        if (lastErr) throw lastErr;
      }
    }
  } catch {
    cleanup();
    return;
  }

  if (closed) {
    remoteSocket.close().catch(() => {});
    return;
  }

  // Send 16-byte ServerAckTag immediately
  try {
    ws.send(ackTag);
  } catch {
    cleanup();
    return;
  }

  // Write 0-RTT InitData first (guaranteed strictly ordered before any WS message)
  if (spec.initData.length > 0) {
    try {
      const initWriter = remoteSocket.writable.getWriter();
      await initWriter.write(spec.initData);
      initWriter.releaseLock();
    } catch {
      cleanup();
      return;
    }
  }

  // Native full-speed bidirectional pipe (workerd C++ stream pump)
  const maskTransform = new TransformStream({
    async transform(chunk, controller) {
      const out = await maskIn(chunk);
      controller.enqueue(out);
    },
  });

  const upPipe = wsReadable
    .pipeThrough(maskTransform)
    .pipeTo(remoteSocket.writable)
    .catch(() => {});

  const downPipe = remoteSocket.readable
    .pipeTo(new WritableStream({
      async write(chunk) {
        if (closed || !chunk || chunk.length === 0) return;
        const out = await maskOut(chunk);
        ws.send(out);
      },
      close() {
        cleanup();
      },
      abort() {
        cleanup();
      },
    }))
    .catch(() => {});

  await Promise.allSettled([upPipe, downPipe]);
  cleanup();
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const uuidStr = env.UUID || '550e8400-e29b-41d4-a716-446655440000';

    // MiLi-Swarm v1.4 XHTTP (stream-one) & Legacy v1.3 Mode B: Full-Duplex HTTP/2 Streaming POST
    if (request.method === 'POST') {
      const clientToken = request.headers.get('x-client-token');
      if (clientToken) {
        const masterSecret = await getMasterSecret(uuidStr);
        const rawPacket = b64UrlDecodeAny(clientToken.trim());
        if (!rawPacket) return decoyResponse(url.pathname);
        const auth = await verifyFastPathEarlyData(masterSecret, rawPacket);
        if (!auth) return decoyResponse(url.pathname);
        const h2NonceHex = Array.from(auth.nonce, (b) => b.toString(16).padStart(2, '0')).join('');
        if (!recordNonceOnce(h2NonceHex)) return decoyResponse(url.pathname);
        return handleH2StreamRequest(request, auth, env, ctx);
      }
      const ctype = (request.headers.get('content-type') || '').toLowerCase();
      if (
        request.body &&
        (url.pathname.startsWith('/xhttp') ||
          ctype.includes('application/grpc') ||
          ctype.includes('application/octet-stream'))
      ) {
        const masterSecret = await getMasterSecret(uuidStr);
        return handleXhttpStreamRequest(request, masterSecret, recordNonceOnce, env, ctx);
      }
    }

    const upgrade = request.headers.get('upgrade');
    if (!upgrade || upgrade.toLowerCase() !== 'websocket') {
      return decoyResponse(url.pathname);
    }

    const masterSecret = await getMasterSecret(uuidStr);

    // MiLi-Swarm v1.1 Fast-Path: 0-RTT Ghost Auth in Sec-WebSocket-Protocol (verified BEFORE 101!)
    const earlyHdr = request.headers.get('sec-websocket-protocol');
    if (earlyHdr) {
      const rawPacket = b64UrlDecodeAny(earlyHdr.trim());
      if (!rawPacket) return decoyResponse(url.pathname);
      const auth = await verifyFastPathEarlyData(masterSecret, rawPacket);
      if (!auth) return decoyResponse(url.pathname);

      const fpNonceHex = Array.from(auth.nonce, (b) => b.toString(16).padStart(2, '0')).join('');
      if (!recordNonceOnce(fpNonceHex)) return decoyResponse(url.pathname);

      const pair = new WebSocketPair();
      const [clientSide, serverSide] = Object.values(pair);
      serverSide.accept();
      const sessionPromise = handleFastPathSession(serverSide, auth, env);
      if (ctx && typeof ctx.waitUntil === 'function') {
        ctx.waitUntil(sessionPromise);
      }
      return new Response(null, { status: 101, webSocket: clientSide });
    }

    const nonce = extractStegoNonce(url, request.headers.get('cookie'));
    if (!nonce) {
      return decoyResponse(url.pathname);
    }

    const nonceHex = Array.from(nonce, (b) => b.toString(16).padStart(2, '0')).join('');
    if (!recordNonceOnce(nonceHex)) {
      return decoyResponse(url.pathname);
    }

    const pair = new WebSocketPair();
    const [clientSide, serverSide] = Object.values(pair);
    serverSide.accept();

    const session = new BinaryChannelSession(serverSide, masterSecret, nonce, env);
    serverSide.addEventListener('message', (ev) => session.onMessage(ev.data));
    serverSide.addEventListener('close', () => session.closeAll());
    serverSide.addEventListener('error', () => session.closeAll());

    return new Response(null, { status: 101, webSocket: clientSide });
  },
};
