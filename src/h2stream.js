// MiLi-Swarm v1.3 Mode B: Full-Duplex HTTP/2 Streaming Transport (No WebSocket Upgrade)
// Compatible with Cloudflare Workers Free Plan (single-request bidirectional stream).

import { connect } from 'cloudflare:sockets';
import { ROUTE_HINT } from './protocol.js';
import { createHeadMasker } from './fastpath.js';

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

export async function handleH2StreamRequest(request, auth, env, ctx) {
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

  const tryDial = async (host, port) => {
    const s = connect({ hostname: host, port });
    await s.opened;
    return s;
  };

  let remoteSocket = null;
  try {
    if (spec.routeHint === ROUTE_HINT.FORCE_PROXY && fallbackList.length > 0) {
      remoteSocket = await tryDial(fallbackList[0].host, fallbackList[0].port);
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
    return new Response(null, { status: 502 });
  }

  // Write 0-RTT InitData first before piping request.body
  if (spec.initData.length > 0) {
    try {
      const initWriter = remoteSocket.writable.getWriter();
      await initWriter.write(spec.initData);
      initWriter.releaseLock();
    } catch {
      try { remoteSocket.close().catch(() => {}); } catch {}
      return new Response(null, { status: 502 });
    }
  }

  // Pipe streaming HTTP/2 POST request body -> remoteSocket.writable
  if (request.body) {
    // Skip optional 1-byte H2 wake preamble (0xA0) used to prevent CF edge POST buffering
    let wakePending = request.headers.get('x-stream-wake') === '1';
    const inTransform = new TransformStream({
      async transform(chunk, controller) {
        let bytes = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
        if (bytes.length === 0) return;
        if (wakePending) {
          wakePending = false;
          if (bytes[0] === 0xA0) {
            bytes = bytes.subarray(1);
            if (bytes.length === 0) return;
          }
        }
        const out = await maskIn(bytes);
        controller.enqueue(out);
      },
    });
    const upPipe = request.body
      .pipeThrough(inTransform)
      .pipeTo(remoteSocket.writable)
      .catch(() => {
        try { remoteSocket.close().catch(() => {}); } catch {}
      });
    if (ctx && typeof ctx.waitUntil === 'function') {
      ctx.waitUntil(upPipe);
    }
  }

  // Stream response: 16-byte ackTag followed by head-masked remoteSocket.readable
  const { readable, writable } = new TransformStream();
  const downPump = (async () => {
    const outWriter = writable.getWriter();
    const reader = remoteSocket.readable.getReader();
    try {
      await outWriter.write(ackTag);
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.length === 0) continue;
        const out = await maskOut(value);
        await outWriter.write(out);
      }
    } catch {
    } finally {
      try { reader.cancel().catch(() => {}); } catch {}
      try { await outWriter.close(); } catch {}
      try { remoteSocket.close().catch(() => {}); } catch {}
    }
  })();

  if (ctx && typeof ctx.waitUntil === 'function') {
    ctx.waitUntil(downPump);
  }

  return new Response(readable, {
    status: 200,
    headers: {
      'content-type': 'application/octet-stream',
      'cache-control': 'no-store, no-transform',
      'x-accel-buffering': 'no',
    },
  });
}
