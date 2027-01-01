import { webcrypto } from 'node:crypto';
if (!globalThis.crypto) globalThis.crypto = webcrypto;
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ADDR_TYPE,
  CAPS,
  CARRIER_MODE,
  CMD,
  CTRL_SUB,
  FLAGS,
  PROTO,
  ROUTE_HINT,
  CTRMaskStream,
  FrameDecoder,
  base64UrlEncode,
  buildServerPrologue,
  buildTelemetryBody,
  computeHmac16,
  concatBytes,
  decodeOpenPayload,
  deriveMasterSecret,
  deriveSessionKeys,
  encodeFrame,
  extractStegoNonce,
  parseProxyHintBody,
  parseUUID,
  uint64BE,
  verifyClientPrologue,
} from '../src/protocol.js';
import { encodePoolSync, decodePoolSync } from '../src/protocol.js';

function toHex(u8) {
  return Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');
}

function fromHex(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

const TEST_UUID = '550e8400-e29b-41d4-a716-446655440000';
const TEST_NONCE = fromHex('00112233445566778899aabbccddeeff');
const TEST_NOW_SEC = 1767000000; // W = 58900000

test('extractStegoNonce supports all 3 web templates', () => {
  const b64 = base64UrlEncode(TEST_NONCE);
  assert.equal(b64.length, 22);

  const u1 = new URL(`https://example.com/assets/chunks/${b64}.js`);
  assert.deepEqual(extractStegoNonce(u1, null), TEST_NONCE);

  const u2 = new URL(`https://example.com/cdn/bundle.mjs?v=${b64}`);
  assert.deepEqual(extractStegoNonce(u2, null), TEST_NONCE);

  const u3 = new URL('https://example.com/api/v2/stream');
  assert.deepEqual(extractStegoNonce(u3, `foo=1; _msid=${b64}; bar=2`), TEST_NONCE);

  assert.equal(extractStegoNonce(new URL('https://example.com/'), null), null);
});

test('Ghost Auth prologue + ±30s skew + invalid rejection', async () => {
  const uuidBytes = parseUUID(TEST_UUID);
  const master = await deriveMasterSecret(uuidBytes);
  const w = Math.floor(TEST_NOW_SEC / 30);
  const keys = await deriveSessionKeys(master, TEST_NONCE, w);

  const mode = CARRIER_MODE.WS_BINARY;
  const caps = CAPS.ZERO_RTT | CAPS.MORPH_HEAD;
  const padLen = 12;
  const macInput = concatBytes(TEST_NONCE, uint64BE(w), new Uint8Array([mode, caps]));
  const authTag = await computeHmac16(keys.authKey, macInput);

  const c2sClient = new CTRMaskStream(keys.c2sMaskKey, keys.c2sMaskIV);
  const meta = new Uint8Array([mode, caps, (padLen >> 8) & 0xff, padLen & 0xff]);
  await c2sClient.xorInPlace(meta);

  const prologue = concatBytes(authTag, meta, new Uint8Array(padLen).fill(0xab));

  // Exact window
  const ok1 = await verifyClientPrologue(master, TEST_NONCE, prologue, TEST_NOW_SEC);
  assert.ok(ok1 && !ok1.incomplete);
  assert.equal(ok1.carrierMode, mode);
  assert.equal(ok1.clientCaps, caps);
  assert.equal(ok1.prologueLen, 32);

  // +25s skew (next window)
  const ok2 = await verifyClientPrologue(master, TEST_NONCE, prologue, TEST_NOW_SEC + 30);
  assert.ok(ok2 && !ok2.incomplete);

  // +90s skew (should reject)
  const badSkew = await verifyClientPrologue(master, TEST_NONCE, prologue, TEST_NOW_SEC + 90);
  assert.equal(badSkew, null);

  // Tampered tag (should reject)
  const tampered = new Uint8Array(prologue);
  tampered[0] ^= 0xff;
  assert.equal(await verifyClientPrologue(master, TEST_NONCE, tampered, TEST_NOW_SEC), null);

  // Server prologue roundtrip
  const srvPro = await buildServerPrologue(ok1.keys, TEST_NONCE, ok1.s2cMask, CAPS.ZERO_RTT, 35);
  assert.equal(srvPro.length, 18);
});

test('Frame encode/decode parity (OPEN 0-RTT, DATA first-64B & second frame, PADDED, CTRL)', async () => {
  const master = await deriveMasterSecret(parseUUID(TEST_UUID));
  const w = Math.floor(TEST_NOW_SEC / 30);
  const keys = await deriveSessionKeys(master, TEST_NONCE, w);

  const txMask = new CTRMaskStream(keys.c2sMaskKey, keys.c2sMaskIV);
  const rxMask = new CTRMaskStream(keys.c2sMaskKey, keys.c2sMaskIV);
  const txFirst = new Set();
  const decoder = new FrameDecoder(rxMask);

  // 1. OPEN with domain + 0-RTT initData
  const host = new TextEncoder().encode('example.com');
  const initData = new TextEncoder().encode('GET / HTTP/1.1\r\nHost: example.com\r\n\r\n');
  const openBody = concatBytes(
    new Uint8Array([PROTO.TCP, ROUTE_HINT.AUTO, ADDR_TYPE.DOMAIN, host.length]),
    host,
    new Uint8Array([0x01, 0xbb]), // port 443
    initData,
  );
  const f1 = await encodeFrame(txMask, txFirst, 1, CMD.OPEN, 0, openBody);

  // 2. First DATA frame (> 64 bytes) -> masks first 64 bytes
  const d1 = new Uint8Array(100);
  for (let i = 0; i < d1.length; i++) d1[i] = i & 0xff;
  const f2 = await encodeFrame(txMask, txFirst, 1, CMD.DATA, 0, d1);

  // 3. Second DATA frame with FLAG_PADDED
  const rawD2 = new TextEncoder().encode('second-chunk');
  const paddedD2 = concatBytes(rawD2, new Uint8Array([0x99, 0x88, 0x77, 3]));
  const f3 = await encodeFrame(txMask, txFirst, 1, CMD.DATA, FLAGS.PADDED, paddedD2);

  // 4. CTRL telemetry
  const tel = buildTelemetryBody(0, 42, 3, 95);
  const f4 = await encodeFrame(txMask, txFirst, 0, CMD.CTRL, 0, tel);

  // Feed fragmented bytes into decoder (3 bytes at a time)
  const wire = concatBytes(f1, f2, f3, f4);
  for (let i = 0; i < wire.length; i += 3) {
    decoder.push(wire.slice(i, i + 3));
  }

  const r1 = await decoder.nextFrame();
  assert.equal(r1.streamId, 1);
  assert.equal(r1.cmd, CMD.OPEN);
  const openSpec = decodeOpenPayload(r1.payload);
  assert.equal(openSpec.host, 'example.com');
  assert.equal(openSpec.port, 443);
  assert.deepEqual(openSpec.initData, initData);

  const r2 = await decoder.nextFrame();
  assert.equal(r2.cmd, CMD.DATA);
  assert.deepEqual(r2.payload, d1);

  const r3 = await decoder.nextFrame();
  assert.equal(r3.cmd, CMD.DATA);
  assert.deepEqual(r3.payload, rawD2);

  const r4 = await decoder.nextFrame();
  assert.equal(r4.streamId, 0);
  assert.equal(r4.cmd, CMD.CTRL);
  assert.equal(r4.payload[0], CTRL_SUB.TELEMETRY);
  assert.equal(r4.payload[5], 95);

  assert.equal(await decoder.nextFrame(), null);
});

test('parseProxyHintBody decodes IPv4 and Domain hints', () => {
  const dom = new TextEncoder().encode('edge.test');
  const body = concatBytes(
    new Uint8Array([2, ADDR_TYPE.IPV4, 1, 2, 3, 4, 0x01, 0xbb, ADDR_TYPE.DOMAIN, dom.length]),
    dom,
    new Uint8Array([0x20, 0xfb]), // 8443
  );
  const hints = parseProxyHintBody(body);
  assert.deepEqual(hints, [
    { host: '1.2.3.4', port: 443 },
    { host: 'edge.test', port: 8443 },
  ]);
});

test('Deterministic cross-language test vector (Worker <-> Go parity)', async () => {
  const master = await deriveMasterSecret(parseUUID(TEST_UUID));
  const w = 58900000;
  const keys = await deriveSessionKeys(master, TEST_NONCE, w);
  const macInput = concatBytes(TEST_NONCE, uint64BE(w), new Uint8Array([CARRIER_MODE.WS_BINARY, CAPS.ZERO_RTT]));
  const authTag = await computeHmac16(keys.authKey, macInput);

  const mask = new CTRMaskStream(keys.c2sMaskKey, keys.c2sMaskIV);
  const sample = new Uint8Array(16);
  await mask.xorInPlace(sample);

  console.log('VECTOR_MASTER:', toHex(master));
  console.log('VECTOR_AUTHKEY:', toHex(keys.authKey));
  console.log('VECTOR_AUTHTAG:', toHex(authTag));
  console.log('VECTOR_C2S_KEYSTREAM_16:', toHex(sample));
  assert.equal(master.length, 32);
  assert.equal(authTag.length, 16);
});

import { FASTPATH_TAG, b64UrlEncodeAny, b64UrlDecodeAny, verifyFastPathEarlyData } from '../src/fastpath.js';
import { formatMiliURI, parseMiliURI } from '../src/fastpath.js';

test('Fast-Path v1.1 0-RTT early-data packet & cross-language vector', async () => {
  const master = await deriveMasterSecret(parseUUID(TEST_UUID));
  const w = 58900000;
  const keys = await deriveSessionKeys(master, TEST_NONCE, w);
  const authTag = await computeHmac16(keys.authKey, concatBytes(TEST_NONCE, uint64BE(w), new Uint8Array([FASTPATH_TAG])));

  const hostBytes = new TextEncoder().encode('ifconfig.me');
  const proxyHint = new TextEncoder().encode('1.2.3.4:443');
  const initData = new TextEncoder().encode('GET / HTTP/1.1');
  const body = concatBytes(
    new Uint8Array([ROUTE_HINT.AUTO, ADDR_TYPE.DOMAIN, hostBytes.length]),
    hostBytes,
    new Uint8Array([0x01, 0xbb, proxyHint.length]),
    proxyHint,
    initData,
  );
  const c2s = new CTRMaskStream(keys.c2sMaskKey, keys.c2sMaskIV);
  await c2s.xorInPlace(body);

  const packet = concatBytes(TEST_NONCE, authTag, body);
  const encoded = b64UrlEncodeAny(packet);
  const decoded = b64UrlDecodeAny(encoded);
  const verified = await verifyFastPathEarlyData(master, decoded, w * 30 + 5);
  assert.ok(verified);
  assert.equal(verified.spec.host, 'ifconfig.me');
  assert.equal(verified.spec.port, 443);
  assert.equal(verified.spec.proxyHint, '1.2.3.4:443');
  assert.deepEqual(verified.spec.initData, initData);
  console.log('VECTOR_FP_TAG:', toHex(authTag));
  console.log('VECTOR_FP_ACK:', toHex(verified.ackTag));
});

test('mili:// URI format & round-trip parse parity', () => {
  const uri = formatMiliURI({
    uuid: '550e8400-e29b-41d4-a716-446655440000',
    host: 'example-worker.workers.dev',
    mode: 'fast',
    frag: true,
    fmin: 20,
    fmax: 60,
    fdelay: 10,
    edge: '45.67.202.173:443',
    relay: '1.2.3.4:443,5.6.7.8:443',
    name: 'MiLi-Swarm FR',
  });
  assert.ok(uri.startsWith('mili://550e8400-e29b-41d4-a716-446655440000@example-worker.workers.dev:443?'));
  const parsed = parseMiliURI(uri);
  assert.equal(parsed.uuid, '550e8400-e29b-41d4-a716-446655440000');
  assert.equal(parsed.host, 'example-worker.workers.dev');
  assert.equal(parsed.port, 443);
  assert.equal(parsed.mode, 'fast');
  assert.equal(parsed.frag, true);
  assert.equal(parsed.edge, '45.67.202.173:443');
  assert.equal(parsed.relay, '1.2.3.4:443,5.6.7.8:443');
  assert.equal(parsed.name, 'MiLi-Swarm FR');
});

test('Signed POOL_SYNC encode/decode + tamper rejection + cross-language vector', async () => {
  const master = await deriveMasterSecret(parseUUID(TEST_UUID));
  const keys = await deriveSessionKeys(master, TEST_NONCE, 58900000);
  const endpoints = [
    { host: '45.67.202.173', port: 443 },
    { host: 'edge.example.com', port: 8443 },
  ];
  const packet = await encodePoolSync(keys.authKey, 42, endpoints);
  console.log('# VECTOR_POOL_SYNC:', toHex(packet));

  const decoded = await decodePoolSync(keys.authKey, packet);
  assert.ok(decoded, 'valid POOL_SYNC must verify');
  assert.equal(decoded.poolVersion, 42);
  assert.equal(decoded.entries.length, 2);
  assert.equal(decoded.entries[0].host, '45.67.202.173');
  assert.equal(decoded.entries[0].port, 443);
  assert.equal(decoded.entries[1].host, 'edge.example.com');
  assert.equal(decoded.entries[1].port, 8443);

  // Tamper 1 byte -> must reject
  const tampered = new Uint8Array(packet);
  tampered[0] ^= 0x01;
  assert.equal(await decodePoolSync(keys.authKey, tampered), null);
});

test('XHTTP stream-one in-body frame parse + URI parity', async () => {
  const { formatMiliURI, parseMiliURI } = await import('../src/fastpath.js');
  const uri = formatMiliURI({
    uuid: '550e8400-e29b-41d4-a716-446655440000',
    host: 'example-worker.workers.dev',
    port: 443,
    mode: 'xhttp',
    path: '/xhttp/550e8400',
    xpad: '100-1000',
    edge: '104.18.0.6',
    name: 'XHTTP Swarm',
  });
  const parsed = parseMiliURI(uri);
  assert.equal(parsed.mode, 'xhttp');
  assert.equal(parsed.path, '/xhttp/550e8400');
  assert.equal(parsed.xpad, '100-1000');
  assert.equal(parsed.fmin, 20);
  assert.equal(parsed.fmax, 60);
  assert.equal(parsed.security, 'tls');

  const { parseXhttpInBodyFrame } = await import('../src/fastpath.js');
  const dummyPkt = new Uint8Array(64).fill(0xab);
  const frame = new Uint8Array(4 + dummyPkt.length + 5);
  frame[0] = 0x4d;
  frame[1] = 0x53;
  frame[2] = (dummyPkt.length >> 8) & 0xff;
  frame[3] = dummyPkt.length & 0xff;
  frame.set(dummyPkt, 4);
  frame.set([1, 2, 3, 4, 5], 4 + dummyPkt.length);
  const res = parseXhttpInBodyFrame(frame);
  assert.equal(res.packet.length, 64);
  assert.equal(res.remainder.length, 5);
  assert.equal(parseXhttpInBodyFrame(new Uint8Array([0x00, 0x01, 0x02, 0x03])).invalid, true);
});
