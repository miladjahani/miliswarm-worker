// MiLi-Swarm v1.0 Protocol Core (Zero-Dependency WebCrypto)
// Shared between Cloudflare Workers runtime and Node.js 18+ test suite.

export const PROTOCOL_LABEL = 'mili-swarm-v1';
export const HKDF_INFO = 'msw1-session';
export const MAX_PAYLOAD_LEN = 32768;
export const MAX_PROLOGUE_PAD = 512;
export const INITIAL_STREAM_WINDOW = 1048576; // 1 MiB (BDP fix for high-RTT uploads)
export const WINDOW_UPDATE_THRESHOLD = 32768; // 32 KiB (anti-bufferbloat smooth refill)
export const MAX_CARRIER_WINDOW = 4194304; // 4 MiB
export const MAX_ACTIVE_STREAMS = 6;
export const FIRST_DATA_MASK_BYTES = 64;

export const CARRIER_MODE = {
  WS_BINARY: 0x01,
  H2_SPLIT: 0x02,
};

export const CAPS = {
  ZERO_RTT: 0x01,
  MORPH_HEAD: 0x02,
  POOL_SYNC: 0x04,
  STATEFUL: 0x08,
};

export const CMD = {
  OPEN: 0x01,
  DATA: 0x02,
  WINDOW_UPDATE: 0x03,
  FIN: 0x04,
  RST: 0x05,
  CTRL: 0x06,
  MORPH: 0x07,
};

export const FLAGS = {
  PADDED: 0x01,
  FULL_MASK: 0x02,
  URGENT: 0x04,
};

export const PROTO = {
  TCP: 0x01,
  UDP: 0x02,
};

export const ROUTE_HINT = {
  AUTO: 0x00,
  FORCE_DIRECT: 0x01,
  FORCE_PROXY: 0x02,
  LOW_LATENCY: 0x04,
};

export const ADDR_TYPE = {
  IPV4: 0x01,
  DOMAIN: 0x02,
  IPV6: 0x03,
};

export const RST_ERR = {
  NORMAL: 0x00,
  DIAL_FAIL: 0x01,
  PROXY_DEAD: 0x02,
  WINDOW_VIOLATION: 0x03,
  IDLE_TIMEOUT: 0x04,
  DRAINING_REJECT: 0x05,
};

export const CTRL_SUB = {
  PING: 0x01,
  PONG: 0x02,
  DRAIN_NOW: 0x03,
  PROXY_HINT: 0x04,
  TELEMETRY: 0x05,
  POOL_SYNC: 0x06,
};

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function parseUUID(uuidStr) {
  const hex = String(uuidStr || '').replace(/-/g, '').trim().toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(hex)) {
    throw new Error('Invalid UUID format');
  }
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function concatBytes(...arrays) {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

export function uint64BE(val) {
  const buf = new Uint8Array(8);
  const view = new DataView(buf.buffer);
  view.setBigUint64(0, BigInt(val), false);
  return buf;
}

export function base64UrlDecode(str) {
  if (!/^[A-Za-z0-9_-]{22}$/.test(str)) return null;
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + '==';
  const bin = atob(b64);
  if (bin.length !== 16) return null;
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function base64UrlEncode(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function extractStegoNonce(urlObj, cookieHeader) {
  // Template 1: /assets/chunks/<22-char-nonce>.js
  const pathMatch = urlObj.pathname.match(/\/assets\/chunks\/([A-Za-z0-9_-]{22})\.js$/);
  if (pathMatch) {
    const n = base64UrlDecode(pathMatch[1]);
    if (n) return n;
  }
  // Template 2: ?v=<22-char-nonce>
  const vParam = urlObj.searchParams.get('v');
  if (vParam) {
    const n = base64UrlDecode(vParam);
    if (n) return n;
  }
  // Template 3: Cookie: _msid=<22-char-nonce>
  if (cookieHeader) {
    const cookieMatch = cookieHeader.match(/(?:^|;\s*)_msid=([A-Za-z0-9_-]{22})(?:;|$)/);
    if (cookieMatch) {
      const n = base64UrlDecode(cookieMatch[1]);
      if (n) return n;
    }
  }
  return null;
}

export function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export async function deriveMasterSecret(uuidBytes) {
  const label = textEncoder.encode(PROTOCOL_LABEL);
  const input = concatBytes(uuidBytes, label);
  const digest = await crypto.subtle.digest('SHA-256', input);
  return new Uint8Array(digest);
}

export async function deriveSessionKeys(masterSecret, nonce16, timeWindow) {
  const salt = concatBytes(nonce16, uint64BE(timeWindow));
  const info = textEncoder.encode(HKDF_INFO);
  const baseKey = await crypto.subtle.importKey('raw', masterSecret, 'HKDF', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt, info },
    baseKey,
    96 * 8,
  );
  const km = new Uint8Array(bits);
  return {
    authKey: km.slice(0, 32),
    c2sMaskKey: km.slice(32, 48),
    c2sMaskIV: km.slice(48, 64),
    s2cMaskKey: km.slice(64, 80),
    s2cMaskIV: km.slice(80, 96),
  };
}

export async function computeHmac16(keyBytes, data) {
  const key = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, data);
  return new Uint8Array(sig).slice(0, 16);
}

function addCounterBE128(counter16, blocks) {
  let carry = blocks;
  for (let i = 15; i >= 0 && carry > 0; i--) {
    const sum = counter16[i] + (carry & 0xff);
    counter16[i] = sum & 0xff;
    carry = (carry >>> 8) + (sum >>> 8);
  }
}

export class CTRMaskStream {
  constructor(keyBytes, iv16) {
    this.keyBytes = keyBytes;
    this.counter = new Uint8Array(iv16);
    this.cryptoKey = null;
    this.buf = new Uint8Array(0);
    this.pos = 0;
  }

  async init() {
    if (!this.cryptoKey) {
      this.cryptoKey = await crypto.subtle.importKey('raw', this.keyBytes, 'AES-CTR', false, ['encrypt']);
    }
    return this;
  }

  async refill(minBytes) {
    await this.init();
    const chunkSize = Math.max(65536, Math.ceil(minBytes / 16) * 16);
    const zeros = new Uint8Array(chunkSize);
    const encrypted = await crypto.subtle.encrypt(
      { name: 'AES-CTR', counter: new Uint8Array(this.counter), length: 128 },
      this.cryptoKey,
      zeros,
    );
    addCounterBE128(this.counter, chunkSize / 16);
    this.buf = new Uint8Array(encrypted);
    this.pos = 0;
  }

  xorInPlaceSync(target, offset = 0, length = target.length - offset) {
    if (this.buf.length - this.pos < length) return false;
    const b = this.buf;
    let p = this.pos;
    for (let i = 0; i < length; i++) {
      target[offset + i] ^= b[p + i];
    }
    this.pos = p + length;
    return true;
  }

  async xorInPlace(target, offset = 0, length = target.length - offset) {
    if (this.xorInPlaceSync(target, offset, length)) return;
    let remaining = length;
    let idx = offset;
    while (remaining > 0) {
      const avail = this.buf.length - this.pos;
      if (avail === 0) {
        await this.refill(remaining);
      }
      const take = Math.min(remaining, this.buf.length - this.pos);
      const b = this.buf;
      const p = this.pos;
      for (let i = 0; i < take; i++) {
        target[idx + i] ^= b[p + i];
      }
      this.pos += take;
      idx += take;
      remaining -= take;
    }
  }
}

export async function verifyClientPrologue(masterSecret, nonce16, prologueBuf, nowSec = Math.floor(Date.now() / 1000)) {
  if (prologueBuf.length < 20) return null;
  const authTag = prologueBuf.slice(0, 16);
  const wNow = Math.floor(nowSec / 30);

  for (const w of [wNow, wNow - 1, wNow + 1]) {
    if (w < 0) continue;
    const keys = await deriveSessionKeys(masterSecret, nonce16, w);
    const c2sMask = new CTRMaskStream(keys.c2sMaskKey, keys.c2sMaskIV);
    const meta = prologueBuf.slice(16, 20);
    await c2sMask.xorInPlace(meta);

    const carrierMode = meta[0];
    const clientCaps = meta[1];
    const padLen = (meta[2] << 8) | meta[3];
    if (padLen > MAX_PROLOGUE_PAD) continue;

    const macInput = concatBytes(nonce16, uint64BE(w), new Uint8Array([carrierMode, clientCaps]));
    const expectedTag = await computeHmac16(keys.authKey, macInput);

    if (timingSafeEqual(authTag, expectedTag)) {
      const totalPrologueLen = 20 + padLen;
      if (prologueBuf.length < totalPrologueLen) {
        return { incomplete: true, needed: totalPrologueLen };
      }
      const s2cMask = new CTRMaskStream(keys.s2cMaskKey, keys.s2cMaskIV);
      await s2cMask.init();
      return {
        incomplete: false,
        timeWindow: w,
        carrierMode,
        clientCaps,
        prologueLen: totalPrologueLen,
        keys,
        c2sMask,
        s2cMask,
      };
    }
  }
  return null;
}

export async function buildServerPrologue(keys, nonce16, s2cMask, serverCaps, softTTLSec) {
  const ackInput = concatBytes(textEncoder.encode('ack'), nonce16);
  const ackTag = await computeHmac16(keys.authKey, ackInput);
  const meta = new Uint8Array([serverCaps & 0xff, softTTLSec & 0xff]);
  await s2cMask.xorInPlace(meta);
  return concatBytes(ackTag, meta);
}

export async function encodeFrame(maskStream, firstDataSet, streamId, cmd, flags, payload = new Uint8Array(0)) {
  if (payload.length > MAX_PAYLOAD_LEN) {
    throw new Error(`Payload too large: ${payload.length}`);
  }
  const out = new Uint8Array(6 + payload.length);
  const view = new DataView(out.buffer);
  view.setUint16(0, streamId, false);
  out[2] = cmd;
  out[3] = flags;
  view.setUint16(4, payload.length, false);
  if (payload.length > 0) {
    out.set(payload, 6);
  }

  // Mask 6-byte header
  await maskStream.xorInPlace(out, 0, 6);

  // Mask payload according to CPU-optimal policy
  if (payload.length > 0) {
    if (
      cmd === CMD.OPEN ||
      cmd === CMD.CTRL ||
      cmd === CMD.WINDOW_UPDATE ||
      cmd === CMD.RST ||
      (flags & FLAGS.FULL_MASK) !== 0
    ) {
      await maskStream.xorInPlace(out, 6, payload.length);
    } else if (cmd === CMD.DATA && !firstDataSet.has(streamId)) {
      firstDataSet.add(streamId);
      await maskStream.xorInPlace(out, 6, Math.min(FIRST_DATA_MASK_BYTES, payload.length));
    }
  }
  return out;
}

export class FrameDecoder {
  constructor(maskStream) {
    this.maskStream = maskStream;
    this.firstDataSet = new Set();
    this.buffer = new Uint8Array(0);
    this.offset = 0;
    this.pendingHeader = null;
  }

  push(chunk) {
    if (chunk.length === 0) return;
    const unread = this.buffer.length - this.offset;
    if (unread === 0) {
      this.buffer = chunk;
      this.offset = 0;
    } else {
      this.buffer = concatBytes(this.buffer.subarray(this.offset), chunk);
      this.offset = 0;
    }
  }

  async nextFrame() {
    if (!this.pendingHeader) {
      if (this.buffer.length - this.offset < 6) return null;
      const hdr = this.buffer.subarray(this.offset, this.offset + 6);
      if (!this.maskStream.xorInPlaceSync(hdr, 0, 6)) {
        await this.maskStream.xorInPlace(hdr, 0, 6);
      }
      const streamId = (hdr[0] << 8) | hdr[1];
      const cmd = hdr[2];
      const flags = hdr[3];
      const payloadLen = (hdr[4] << 8) | hdr[5];
      if (payloadLen > MAX_PAYLOAD_LEN) {
        throw new Error(`Invalid frame payloadLen: ${payloadLen}`);
      }
      this.pendingHeader = { streamId, cmd, flags, payloadLen };
      this.offset += 6;
    }

    const { streamId, cmd, flags, payloadLen } = this.pendingHeader;
    if (this.buffer.length - this.offset < payloadLen) return null;

    let payload = this.buffer.subarray(this.offset, this.offset + payloadLen);
    this.offset += payloadLen;
    if (this.offset === this.buffer.length) {
      this.buffer = new Uint8Array(0);
      this.offset = 0;
    }
    this.pendingHeader = null;

    if (payloadLen > 0) {
      if (
        cmd === CMD.OPEN ||
        cmd === CMD.CTRL ||
        cmd === CMD.WINDOW_UPDATE ||
        cmd === CMD.RST ||
        (flags & FLAGS.FULL_MASK) !== 0
      ) {
        await this.maskStream.xorInPlace(payload, 0, payloadLen);
      } else if (cmd === CMD.DATA && !this.firstDataSet.has(streamId)) {
        this.firstDataSet.add(streamId);
        await this.maskStream.xorInPlace(payload, 0, Math.min(FIRST_DATA_MASK_BYTES, payloadLen));
      }

      if (cmd === CMD.DATA && (flags & FLAGS.PADDED) !== 0) {
        const padLen = payload[payload.length - 1];
        if (padLen + 1 > payload.length) {
          throw new Error('Invalid DATA padding length');
        }
        payload = payload.slice(0, payload.length - 1 - padLen);
      }
    }

    return { streamId, cmd, flags, payload };
  }
}

export function decodeOpenPayload(payload) {
  if (payload.length < 6) throw new Error('OPEN payload too short');
  const proto = payload[0];
  const routeHint = payload[1];
  const addrType = payload[2];
  let offset = 3;
  let host = '';

  if (addrType === ADDR_TYPE.IPV4) {
    if (payload.length < offset + 4 + 2) throw new Error('OPEN IPv4 truncated');
    host = `${payload[offset]}.${payload[offset + 1]}.${payload[offset + 2]}.${payload[offset + 3]}`;
    offset += 4;
  } else if (addrType === ADDR_TYPE.DOMAIN) {
    const len = payload[offset++];
    if (payload.length < offset + len + 2) throw new Error('OPEN Domain truncated');
    host = textDecoder.decode(payload.slice(offset, offset + len));
    offset += len;
  } else if (addrType === ADDR_TYPE.IPV6) {
    if (payload.length < offset + 16 + 2) throw new Error('OPEN IPv6 truncated');
    const parts = [];
    const view = new DataView(payload.buffer, payload.byteOffset + offset, 16);
    for (let i = 0; i < 8; i++) {
      parts.push(view.getUint16(i * 2, false).toString(16));
    }
    host = `[${parts.join(':')}]`;
    offset += 16;
  } else {
    throw new Error(`Unsupported AddrType: ${addrType}`);
  }

  const port = (payload[offset] << 8) | payload[offset + 1];
  offset += 2;
  const initData = payload.slice(offset);
  return { proto, routeHint, addrType, host, port, initData };
}

export function parseProxyHintBody(body) {
  if (body.length < 1) return [];
  const count = Math.min(body[0], 3);
  let offset = 1;
  const list = [];
  for (let i = 0; i < count && offset < body.length; i++) {
    const addrType = body[offset++];
    let host = '';
    if (addrType === ADDR_TYPE.IPV4) {
      if (offset + 6 > body.length) break;
      host = `${body[offset]}.${body[offset + 1]}.${body[offset + 2]}.${body[offset + 3]}`;
      offset += 4;
    } else if (addrType === ADDR_TYPE.DOMAIN) {
      if (offset + 1 > body.length) break;
      const len = body[offset++];
      if (offset + len + 2 > body.length) break;
      host = textDecoder.decode(body.slice(offset, offset + len));
      offset += len;
    } else {
      break;
    }
    const port = (body[offset] << 8) | body[offset + 1];
    offset += 2;
    list.push({ host, port });
  }
  return list;
}

export function buildTelemetryBody(egressMode, dialRttMs, activeStreams, healthScore) {
  const out = new Uint8Array(6);
  out[0] = CTRL_SUB.TELEMETRY;
  out[1] = egressMode & 0xff;
  out[2] = (dialRttMs >> 8) & 0xff;
  out[3] = dialRttMs & 0xff;
  out[4] = activeStreams & 0xff;
  out[5] = Math.max(0, Math.min(100, healthScore)) & 0xff;
  return out;
}

// Signed POOL_SYNC (SPEC Section 5, SubCmd 0x06):
// PoolVersion (4B BE) || EntryCount (1B) || [AddrType(1B) | Addr | Port(2B BE)]* || HMAC16(AuthKey, Body)
export async function encodePoolSync(authKey, poolVersion, endpoints) {
  const parts = [];
  const header = new Uint8Array(5);
  new DataView(header.buffer).setUint32(0, poolVersion >>> 0, false);
  const limited = endpoints.slice(0, 16);
  header[4] = limited.length;
  parts.push(header);

  for (const ep of limited) {
    const host = ep.host;
    const port = ep.port || 443;
    const ipv4Match = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (ipv4Match) {
      const entry = new Uint8Array(1 + 4 + 2);
      entry[0] = ADDR_TYPE.IPV4;
      entry[1] = parseInt(ipv4Match[1], 10) & 0xff;
      entry[2] = parseInt(ipv4Match[2], 10) & 0xff;
      entry[3] = parseInt(ipv4Match[3], 10) & 0xff;
      entry[4] = parseInt(ipv4Match[4], 10) & 0xff;
      entry[5] = (port >> 8) & 0xff;
      entry[6] = port & 0xff;
      parts.push(entry);
    } else {
      const dom = textEncoder.encode(host).slice(0, 255);
      const entry = new Uint8Array(1 + 1 + dom.length + 2);
      entry[0] = ADDR_TYPE.DOMAIN;
      entry[1] = dom.length;
      entry.set(dom, 2);
      entry[2 + dom.length] = (port >> 8) & 0xff;
      entry[3 + dom.length] = port & 0xff;
      parts.push(entry);
    }
  }

  const body = concatBytes(...parts);
  const sig = await computeHmac16(authKey, body);
  return concatBytes(body, sig);
}

export async function decodePoolSync(authKey, raw) {
  if (!raw || raw.length < 5 + 16) return null;
  const body = raw.subarray(0, raw.length - 16);
  const sig = raw.subarray(raw.length - 16);
  const expected = await computeHmac16(authKey, body);
  if (!timingSafeEqual(sig, expected)) return null;

  const poolVersion = new DataView(body.buffer, body.byteOffset, 4).getUint32(0, false);
  const count = body[4];
  const entries = [];
  let off = 5;
  for (let i = 0; i < count && off < body.length; i++) {
    const t = body[off++];
    if (t === ADDR_TYPE.IPV4 && off + 6 <= body.length) {
      const host = `${body[off]}.${body[off + 1]}.${body[off + 2]}.${body[off + 3]}`;
      off += 4;
      const port = (body[off] << 8) | body[off + 1];
      off += 2;
      entries.push({ host, port });
    } else if (t === ADDR_TYPE.DOMAIN && off < body.length) {
      const len = body[off++];
      if (off + len + 2 > body.length) break;
      const host = textDecoder.decode(body.subarray(off, off + len));
      off += len;
      const port = (body[off] << 8) | body[off + 1];
      off += 2;
      entries.push({ host, port });
    } else {
      break;
    }
  }
  return { poolVersion, entries };
}
