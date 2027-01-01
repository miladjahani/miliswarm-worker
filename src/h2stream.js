// MiLi-Swarm v1.4 XHTTP (stream-one) Full-Duplex HTTP/2 Streaming Transport
// Modeled directly on MiLi-Panel's handleXhttpRequest:
// - In-body [0x4D, 0x53, lenHi, lenLo, earlyPacket...] header (zero custom auth headers)
// - Backward-compatible with v1.3 X-Client-Token header
// - Content-Type: application/grpc + X-Accel-Buffering: no + random X-Padding
// - 32-conn guard, 45s idle watchdog, 8-chunk V8 yield, TLS Fatal Alert ProxyIP retry

import { connect } from 'cloudflare:sockets';
import { ROUTE_HINT } from './protocol.js';
import { createHeadMasker, parseXhttpInBodyFrame, SWARM_XHTTP_MAGIC_0, SWARM_XHTTP_MAGIC_1, verifyFastPathEarlyData } from './fastpath.js';


const XHTTP_MAX_CONCURRENT = 32;
const XHTTP_IDLE_TIMEOUT_MS = 45000;
const XHTTP_YIELD_EVERY = 8;
const FIRST_BYTE_TIMEOUT_MS = 2800;
let activeXhttpConns = 0;

const SWARM_CF_PROXIED_HOSTS = [
  'openai.com', 'chatgpt.com', 'oaistatic.com', 'oaiusercontent.com',
  'anthropic.com', 'claude.ai', 'claude.com', 'api.anthropic.com',
  'discord.com', 'discordapp.com', 'perplexity.ai', 'cursor.sh', 'cursor.com',
  'midjourney.com', 'grok.com', 'x.ai', 'npmjs.org', 'gitlab.com', 'canva.com',
  'binance.com', 'coinbase.com', 'tradingview.com', 'speedtest.net',
  'cp.cloudflare.com', 'cloudflare.com', 'workers.dev', 'pages.dev',
];

function isIpLiteral(host) {
  const h = (host || '').replace(/^\[|\]$/g, '').trim();
  if (!h) return false;
  if (h.includes(':')) return true;
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(h);
}

function isCfProxiedHost(host) {
  const h = (host || '').toLowerCase().trim();
  if (!h || isIpLiteral(h)) return false;
  for (const dom of SWARM_CF_PROXIED_HOSTS) {
    if (h === dom || h.endsWith('.' + dom)) return true;
  }
  return false;
}

function isTlsFatalAlert(chunk) {
  return Boolean(chunk && chunk.byteLength >= 7 && chunk[0] === 0x15 && chunk[1] === 0x03 && chunk[5] === 0x02);
}

export function randomPaddingToken(minLen = 100, maxLen = 1000) {
  const span = Math.max(1, maxLen - minLen + 1);
  const rand = new Uint8Array(2);
  crypto.getRandomValues(rand);
  const len = minLen + (((rand[0] << 8) | rand[1]) % span);
  const alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  const raw = new Uint8Array(len);
  crypto.getRandomValues(raw);
  let out = '';
  for (let i = 0; i < len; i++) out += alphabet[raw[i] % alphabet.length];
  return out;
}


function parseRelayEndpoint(raw) {
  if (!raw || typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith('[')) {
    const end = trimmed.indexOf(']');
    if (end === -1) return null;
    const host = trimmed.slice(1, end);
    const rest = trimmed.slice(end + 1);
    const port = rest.startsWith(':') ? parseInt(rest.slice(1), 10) : 443;
    return host ? { host, port: port > 0 && port <= 65535 ? port : 443 } : null;
  }
  const idx = trimmed.lastIndexOf(':');
  if (idx > 0 && trimmed.indexOf(':') === idx) {
    const host = trimmed.slice(0, idx).trim();
    const port = parseInt(trimmed.slice(idx + 1), 10);
    return host ? { host, port: port > 0 && port <= 65535 ? port : 443 } : null;
  }
  return { host: trimmed, port: 443 };
}

async function tryDialWithTimeout(host, port, timeoutMs = 4500) {
  const s = connect({ hostname: host, port });
  let timer = null;
  try {
    await Promise.race([
      s.opened,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('dial_timeout')), timeoutMs);
      }),
    ]);
    return s;
  } catch (e) {
    try { s.close().catch(() => {}); } catch {}
    throw e;
  } finally {
    if (timer !== null) clearTimeout(timer);
  }
}

function runXhttpStreamCore(bodyReader, initialRemainder, wakeStrip, resolveAuth, env, ctx) {
  if (activeXhttpConns >= XHTTP_MAX_CONCURRENT) {
    return new Response('Too many connections', { status: 429 });
  }
  activeXhttpConns++;

  const readable = new ReadableStream({
    start(controller) {
      const work = (async () => {
        let remoteSocket = null;
        let remoteWriter = null;
        let closed = false;
        let idleTimer = null;

        const closeAll = () => {
          if (closed) return;
          closed = true;
          if (idleTimer) { clearTimeout(idleTimer); idleTimer = null; }
          activeXhttpConns = Math.max(0, activeXhttpConns - 1);
          try { bodyReader?.releaseLock(); } catch {}
          try { remoteWriter?.releaseLock(); } catch {}
          try { remoteSocket?.close?.().catch(() => {}); } catch {}
          try { controller.close(); } catch {}
        };

        const touchIdle = () => {
          if (idleTimer) clearTimeout(idleTimer);
          if (!closed) idleTimer = setTimeout(closeAll, XHTTP_IDLE_TIMEOUT_MS);
        };
        touchIdle();

        try {
          const resolved = await resolveAuth(bodyReader);
          if (!resolved || !resolved.auth) {
            closeAll();
            return;
          }
          const { auth, remainder } = resolved;
          const { spec, c2sMask, s2cMask, ackTag } = auth;
          const maskIn = createHeadMasker(c2sMask);
          const maskOut = createHeadMasker(s2cMask);

          const fallbackList = [];
          const pushEndpoints = (raw) => {
            if (!raw) return;
            for (const part of String(raw).split(',')) {
              const cleaned = part.split('#')[0].trim();
              if (!cleaned || /^mesh:/i.test(cleaned)) continue;
              const ep = parseRelayEndpoint(cleaned);
              if (ep && !fallbackList.some((x) => x.host === ep.host && x.port === ep.port)) {
                fallbackList.push(ep);
              }
            }
          };
          pushEndpoints(spec.proxyHint);
          pushEndpoints(env.FALLBACK_HOST || env.RELAY_HOST || env.PROXY_IP || env.DEFAULT_PROXY_IP || '');

          let uplinkStarted = false;
          let wakePending = wakeStrip;
          const extraInit = remainder && remainder.byteLength > 0 ? remainder : initialRemainder;

          const startUplink = () => {
            if (!bodyReader) return;
            const upTask = (async () => {
              try {
                if (extraInit && extraInit.byteLength > 0 && remoteWriter) {
                  let bytes = extraInit;
                  if (wakePending) {
                    wakePending = false;
                    if (bytes[0] === 0xa0) bytes = bytes.subarray(1);
                  }
                  if (bytes.byteLength > 0) {
                    await remoteWriter.write(await maskIn(bytes));
                  }
                }
                while (!closed) {
                  const { value, done } = await bodyReader.read();
                  if (done) break;
                  if (value && value.byteLength > 0 && remoteWriter) {
                    touchIdle();
                    let bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
                    if (wakePending) {
                      wakePending = false;
                      if (bytes[0] === 0xa0) bytes = bytes.subarray(1);
                    }
                    if (bytes.byteLength > 0) {
                      await remoteWriter.write(await maskIn(bytes));
                    }
                  }
                }
              } catch {}
            })();
            if (ctx && typeof ctx.waitUntil === 'function') ctx.waitUntil(upTask);
          };

          const pumpSocket = async (sock, allowRetry) => {
            remoteSocket = sock;
            remoteWriter = sock.writable.getWriter();
            if (spec.initData.length > 0) {
              await remoteWriter.write(spec.initData);
            }
            if (!uplinkStarted) {
              uplinkStarted = true;
              startUplink();
            }
            let receivedAny = false;
            let ackSent = false;
            let chunkCount = 0;
            const reader = sock.readable.getReader();
            // Only defer ackTag/watchdog when early initData was already sent; otherwise client
            // waits for HTTP 200 + ackTag before sending its first bytes (prevents H2 stream-one deadlock).
            const canInspectFirstByte = allowRetry && spec.initData.length > 0;
            const watchdog = canInspectFirstByte
              ? setTimeout(() => {
                  if (!receivedAny && !closed && remoteSocket === sock) {
                    try { sock.close?.().catch(() => {}); } catch {}
                  }
                }, FIRST_BYTE_TIMEOUT_MS)
              : null;

            const ensureAck = () => {
              if (!ackSent) {
                controller.enqueue(ackTag);
                ackSent = true;
              }
            };

            if (!canInspectFirstByte) {
              ensureAck();
            }

            try {
              while (!closed) {
                const { value, done } = await reader.read();
                if (done) break;
                if (value && value.byteLength > 0) {
                  touchIdle();
                  if (!receivedAny && canInspectFirstByte && isTlsFatalAlert(value)) {
                    break;
                  }
                  if (!receivedAny) {
                    receivedAny = true;
                    if (watchdog) clearTimeout(watchdog);
                  }
                  ensureAck();
                  controller.enqueue(await maskOut(value));
                  if (++chunkCount % XHTTP_YIELD_EVERY === 0) {
                    await new Promise((r) => setTimeout(r, 0));
                  }
                }
              }
            } catch {} finally {
              if (watchdog) clearTimeout(watchdog);
              try { reader.releaseLock(); } catch {}
            }
            return receivedAny || ackSent;
          };

          const preferRelay =
            fallbackList.length > 0 &&
            spec.routeHint !== ROUTE_HINT.FORCE_DIRECT &&
            !isIpLiteral(spec.host) &&
            (spec.routeHint === ROUTE_HINT.FORCE_PROXY || isCfProxiedHost(spec.host));

          let succeeded = false;
          if (preferRelay) {
            for (let i = 0; i < fallbackList.length && !closed; i++) {
              const fb = fallbackList[i];
              try {
                const sock = await tryDialWithTimeout(fb.host, fb.port, 2500);
                if (await pumpSocket(sock, true)) {
                  succeeded = true;
                  break;
                }
              } catch {}
              try { remoteWriter?.releaseLock(); } catch {}
              try { remoteSocket?.close?.().catch(() => {}); } catch {}
            }
          }

          if (!succeeded && !closed) {
            try {
              const sock = await tryDialWithTimeout(spec.host, spec.port, 4500);
              const allowRetry = spec.routeHint !== ROUTE_HINT.FORCE_DIRECT && fallbackList.length > 0 && !preferRelay;
              if (await pumpSocket(sock, allowRetry)) {
                succeeded = true;
              }
            } catch {}
            if (!succeeded) {
              try { remoteWriter?.releaseLock(); } catch {}
              try { remoteSocket?.close?.().catch(() => {}); } catch {}
            }
          }

          if (!succeeded && !closed && !preferRelay && spec.routeHint !== ROUTE_HINT.FORCE_DIRECT) {
            for (let i = 0; i < fallbackList.length && !closed; i++) {
              const fb = fallbackList[i];
              const isLast = i === fallbackList.length - 1;
              try {
                const sock = await tryDialWithTimeout(fb.host, fb.port, 2500);
                if (await pumpSocket(sock, !isLast)) {
                  succeeded = true;
                  break;
                }
              } catch {}
              try { remoteWriter?.releaseLock(); } catch {}
              try { remoteSocket?.close?.().catch(() => {}); } catch {}
            }
          }
        } catch {}
        closeAll();
      })();
      if (ctx && typeof ctx.waitUntil === 'function') ctx.waitUntil(work);
    },
  }, new ByteLengthQueuingStrategy({ highWaterMark: 128 * 1024 }));

  return new Response(readable, {
    status: 200,
    headers: {
      'content-type': 'application/grpc',
      'cache-control': 'no-store, no-transform',
      'x-accel-buffering': 'no',
      'x-padding': randomPaddingToken(100, 1000),
    },
  });
}

// Legacy v1.3 entry point (X-Client-Token header)
export async function handleH2StreamRequest(request, auth, env, ctx) {
  const bodyReader = request.body ? request.body.getReader() : null;
  const wakeStrip = request.headers.get('x-stream-wake') === '1';
  return runXhttpStreamCore(
    bodyReader,
    null,
    wakeStrip,
    async () => ({ auth, remainder: null }),
    env,
    ctx,
  );
}

// New v1.4 XHTTP (stream-one) in-body entry point (no custom auth header)
export async function handleXhttpStreamRequest(request, masterSecret, recordNonceOnce, env, ctx) {
  if (!request.body) {
    return new Response('Bad Request', { status: 400 });
  }
  const bodyReader = request.body.getReader();
  return runXhttpStreamCore(
    bodyReader,
    null,
    false,
    async (reader) => {
      let buf = new Uint8Array(0);
      while (buf.byteLength < 16400) {
        const { value, done } = await reader.read();
        if (value && value.byteLength > 0) {
          const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
          const merged = new Uint8Array(buf.byteLength + chunk.byteLength);
          merged.set(buf, 0);
          merged.set(chunk, buf.byteLength);
          buf = merged;
          const parsed = parseXhttpInBodyFrame(buf);
          if (parsed.invalid) return null;
          if (parsed.packet) {
            const auth = await verifyFastPathEarlyData(masterSecret, parsed.packet);
            if (!auth) return null;
            const nonceHex = Array.from(auth.nonce, (b) => b.toString(16).padStart(2, '0')).join('');
            if (!recordNonceOnce(nonceHex)) return null;
            return { auth, remainder: parsed.remainder };
          }
        }
        if (done) break;
      }
      return null;
    },
    env,
    ctx,
  );
}
