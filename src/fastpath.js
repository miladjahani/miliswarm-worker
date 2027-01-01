// MiLi-Swarm v1.1 Fast-Path (0-RTT Sec-WebSocket-Protocol + Native Pipe)
// Zero-dependency WebCrypto implementation shared between Cloudflare Workers and Node tests.

import {
  ADDR_TYPE,
  FIRST_DATA_MASK_BYTES,
  CTRMaskStream,
  computeHmac16,
  concatBytes,
  deriveSessionKeys,
  timingSafeEqual,
  uint64BE,
} from './protocol.js';

export const FASTPATH_TAG = 0x11;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function b64UrlDecodeAny(str) {
  if (!str || !/^[A-Za-z0-9_-]+$/.test(str)) return null;
  const padLen = (4 - (str.length % 4)) % 4;
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(padLen);
  try {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

export function b64UrlEncodeAny(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function decodeFastPathBody(body) {
  if (body.length < 7) throw new Error('fastpath body too short');
  const routeHint = body[0];
  const addrType = body[1];
  let off = 2;
  let host = '';

  if (addrType === ADDR_TYPE.IPV4) {
    if (body.length < off + 4 + 3) throw new Error('fastpath ipv4 truncated');
    host = `${body[off]}.${body[off + 1]}.${body[off + 2]}.${body[off + 3]}`;
    off += 4;
  } else if (addrType === ADDR_TYPE.DOMAIN) {
    const len = body[off++];
    if (body.length < off + len + 3) throw new Error('fastpath domain truncated');
    host = textDecoder.decode(body.subarray(off, off + len));
    off += len;
  } else if (addrType === ADDR_TYPE.IPV6) {
    if (body.length < off + 16 + 3) throw new Error('fastpath ipv6 truncated');
    const parts = [];
    const view = new DataView(body.buffer, body.byteOffset + off, 16);
    for (let i = 0; i < 8; i++) parts.push(view.getUint16(i * 2, false).toString(16));
    host = `[${parts.join(':')}]`;
    off += 16;
  } else {
    throw new Error(`unsupported addrType: ${addrType}`);
  }

  const port = (body[off] << 8) | body[off + 1];
  off += 2;

  const proxyHintLen = body[off++];
  if (body.length < off + proxyHintLen) throw new Error('fastpath proxyHint truncated');
  const proxyHint = proxyHintLen > 0 ? textDecoder.decode(body.subarray(off, off + proxyHintLen)) : '';
  off += proxyHintLen;

  const initData = body.slice(off);
  return { routeHint, addrType, host, port, proxyHint, initData };
}

export async function verifyFastPathEarlyData(masterSecret, rawPacket, nowSec = Math.floor(Date.now() / 1000)) {
  if (!rawPacket || rawPacket.length < 39) return null;
  const nonce = rawPacket.slice(0, 16);
  const authTag = rawPacket.slice(16, 32);
  const wNow = Math.floor(nowSec / 30);

  for (const w of [wNow, wNow - 1, wNow + 1]) {
    if (w < 0) continue;
    const keys = await deriveSessionKeys(masterSecret, nonce, w);
    const macInput = concatBytes(nonce, uint64BE(w), new Uint8Array([FASTPATH_TAG]));
    const expected = await computeHmac16(keys.authKey, macInput);
    if (timingSafeEqual(authTag, expected)) {
      const c2sMask = new CTRMaskStream(keys.c2sMaskKey, keys.c2sMaskIV);
      const s2cMask = new CTRMaskStream(keys.s2cMaskKey, keys.s2cMaskIV);
      await c2sMask.init();
      await s2cMask.init();

      const body = rawPacket.slice(32);
      await c2sMask.xorInPlace(body, 0, body.length);
      const spec = decodeFastPathBody(body);

      const ackTag = await computeHmac16(keys.authKey, concatBytes(textEncoder.encode('ack11'), nonce));
      return { nonce, keys, c2sMask, s2cMask, ackTag, spec };
    }
  }
  return null;
}

export function createHeadMasker(maskStream) {
  let remaining = FIRST_DATA_MASK_BYTES;
  return async (chunk) => {
    if (remaining <= 0 || chunk.length === 0) return chunk;
    const n = Math.min(remaining, chunk.length);
    const out = new Uint8Array(chunk);
    await maskStream.xorInPlace(out, 0, n);
    remaining -= n;
    return out;
  };
}

export function formatMiliURI(opts) {
  const {
    uuid,
    host,
    port = 443,
    mode = 'fast',
    path = '',
    security = '',
    xpad = '',
    alpn = '',
    frag = true,
    fmin = 20,
    fmax = 60,
    fdelay = 10,
    edge = '',
    sni = '',
    relay = '',
    name = 'MiLi-Swarm',
  } = opts;
  const params = new URLSearchParams();
  params.set('mode', mode);
  if (path) params.set('path', path);
  if (security === 'none') params.set('security', 'none');
  if (xpad) params.set('xpad', xpad);
  if (alpn) params.set('alpn', alpn);
  params.set('frag', frag ? '1' : '0');
  if (frag) {
    params.set('fmin', String(fmin));
    params.set('fmax', String(fmax));
    params.set('fdelay', String(fdelay));
  }
  if (edge) params.set('edge', edge);
  if (sni && sni !== host) params.set('sni', sni);
  if (relay) params.set('relay', relay);
  const tag = name ? `#${encodeURIComponent(name)}` : '';
  return `mili://${uuid}@${host}:${port}?${params.toString()}${tag}`;
}

export function parseMiliURI(raw) {
  if (!raw || !raw.startsWith('mili://')) {
    throw new Error('invalid mili:// scheme');
  }
  const normalized = 'https://' + raw.slice('mili://'.length);
  const u = new URL(normalized);
  const uuid = decodeURIComponent(u.username || '').trim();
  const host = u.hostname;
  const port = u.port ? parseInt(u.port, 10) : 443;
  if (!uuid || !host) throw new Error('missing uuid or host');
  const q = u.searchParams;
  const mode = (q.get('mode') || 'fast').toLowerCase();
  const path = (q.get('path') || '').trim();
  const security = (q.get('security') || ([80, 8080, 8880, 2052, 2082, 2086, 2095].includes(port) ? 'none' : 'tls')).toLowerCase();
  const xpad = (q.get('xpad') || q.get('xPaddingBytes') || '').trim();
  const alpn = (q.get('alpn') || '').trim();
  const fragRaw = q.get('frag');
  const frag = fragRaw === null ? true : (fragRaw === '1' || fragRaw.toLowerCase() === 'true');
  const fmin = parseInt(q.get('fmin') || '20', 10) || 20;
  const fmax = parseInt(q.get('fmax') || '60', 10) || 60;
  const fdelay = parseInt(q.get('fdelay') || '10', 10) || 10;
  const edge = (q.get('edge') || '').trim();
  const sni = (q.get('sni') || '').trim();
  const relay = (q.get('relay') || q.get('fb') || '').trim();
  const name = u.hash ? decodeURIComponent(u.hash.slice(1)) : 'MiLi-Swarm';
  return { uuid, host, port, mode, path, security, xpad, alpn, frag, fmin, fmax, fdelay, edge, sni, relay, name };
}

export const SWARM_XHTTP_MAGIC_0 = 0x4d; // 'M'
export const SWARM_XHTTP_MAGIC_1 = 0x53; // 'S'

export function parseXhttpInBodyFrame(buf) {
  if (!buf || buf.byteLength < 4) return { incomplete: true };
  if (buf[0] !== SWARM_XHTTP_MAGIC_0 || buf[1] !== SWARM_XHTTP_MAGIC_1) {
    return { invalid: true };
  }
  const pktLen = (buf[2] << 8) | buf[3];
  if (pktLen < 39 || pktLen > 16384) {
    return { invalid: true };
  }
  if (buf.byteLength < 4 + pktLen) {
    return { incomplete: true };
  }
  return {
    packet: buf.subarray(4, 4 + pktLen),
    remainder: buf.subarray(4 + pktLen),
  };
}
