import test from 'node:test';
import assert from 'node:assert/strict';
import {
  VERSION_BYTE,
  decodeBase64Url,
  encodeBase64Url,
  encryptEnvelope,
  decryptEnvelope,
  verifyCommitment,
} from '../crypto-envelope.mjs';

test('Base64URL encodes and decodes all padding mod-3 lengths without +, /, =, or newlines', () => {
  for (let len = 0; len <= 128; len++) {
    const bytes = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      bytes[i] = (i * 37 + 13) & 0xff;
    }
    const encoded = encodeBase64Url(bytes);
    assert.match(encoded, /^[A-Za-z0-9_-]*$/, `invalid chars at len=${len}`);
    const decoded = decodeBase64Url(encoded);
    assert.deepEqual(decoded, bytes, `mismatch at len=${len}`);
  }
});

test('Base64URL rejects invalid characters and impossible length (mod 4 === 1)', () => {
  assert.throws(() => decodeBase64Url('abc+def'), /Invalid Base64URL/i);
  assert.throws(() => decodeBase64Url('abc/def'), /Invalid Base64URL/i);
  assert.throws(() => decodeBase64Url('abc='), /Invalid Base64URL/i);
  assert.throws(() => decodeBase64Url('a'), /Invalid Base64URL/i);
});

test('encryptEnvelope and decryptEnvelope round-trip slim payload without redundant fields', async () => {
  const payload = {
    v: 1,
    s: 1,
    g: 'Zoë O\'Connor',
    t: 5,
    r: 'Sipho\\Jr "Ace" 🎁',
  };

  const token = await encryptEnvelope(payload);
  assert.match(token, /^[A-Za-z0-9_-]+$/);
  assert.ok(token.length < 180, `Expected compact token < 180 chars, got ${token.length}`);

  const raw = decodeBase64Url(token);
  assert.equal(raw[0], VERSION_BYTE);

  const decrypted = await decryptEnvelope(token);
  assert.deepEqual(decrypted, payload);
});

test('decryptEnvelope remains backwards-compatible with legacy 9-field payloads', async () => {
  const legacyPayload = {
    v: 1,
    e: 'Family Xmas',
    b: 'R250',
    d: '25 Dec',
    s: 2,
    g: 'Thandi',
    t: 4,
    r: 'Mandla',
    p: 'A9F3-82C1',
  };
  const token = await encryptEnvelope(legacyPayload);
  const decrypted = await decryptEnvelope(token);
  assert.equal(decrypted.s, 2);
  assert.equal(decrypted.g, 'Thandi');
  assert.equal(decrypted.t, 4);
  assert.equal(decrypted.r, 'Mandla');
});

test('encryptEnvelope generates unique key, IV, and token on every call', async () => {
  const payload = { v: 1, s: 2, g: 'Thandi', t: 4, r: 'Mandla' };

  const tokens = new Set();
  const keys = new Set();
  const ivs = new Set();
  for (let i = 0; i < 30; i++) {
    const token = await encryptEnvelope(payload);
    tokens.add(token);
    const bytes = decodeBase64Url(token);
    keys.add(encodeBase64Url(bytes.slice(1, 17)));
    ivs.add(encodeBase64Url(bytes.slice(17, 29)));
  }

  assert.equal(tokens.size, 30);
  assert.equal(keys.size, 30);
  assert.equal(ivs.size, 30);
});

test('decryptEnvelope rejects 1-bit tampering in IV, ciphertext, or GCM auth tag', async () => {
  const payload = { v: 1, s: 3, g: 'Linda', t: 6, r: 'Bongani' };

  const token = await encryptEnvelope(payload);
  const original = decodeBase64Url(token);

  for (const offset of [17, 30, original.length - 1]) {
    const tampered = new Uint8Array(original);
    tampered[offset] ^= 0x01;
    await assert.rejects(
      () => decryptEnvelope(encodeBase64Url(tampered)),
      /Invalid or corrupted/i,
      `expected failure when flipping bit at offset ${offset}`
    );
  }
});

test('decryptEnvelope rejects empty, truncated, wrong-version, self-draw, and malformed tokens', async () => {
  await assert.rejects(() => decryptEnvelope(''), /Missing/i);
  await assert.rejects(() => decryptEnvelope('abc'), /Invalid or corrupted/i);
  await assert.rejects(() => encryptEnvelope({ v: 1, s: 2, g: 'A', t: 2, r: 'B' }), /slot/i);

  const valid = decodeBase64Url(await encryptEnvelope({ v: 1, s: 1, g: 'A', t: 2, r: 'B' }));

  const wrongVersion = new Uint8Array(valid);
  wrongVersion[0] = 0x02;
  await assert.rejects(() => decryptEnvelope(encodeBase64Url(wrongVersion)), /Unsupported/i);

  const truncated = valid.slice(0, valid.length - 5);
  await assert.rejects(() => decryptEnvelope(encodeBase64Url(truncated)), /Invalid or corrupted/i);
});

test('verifyCommitment validates canonical salted SHA-256 hash and detects any tampering', async () => {
  const canonical = 'SS-V1|N=4|MAP=1>3,2>4,3>2,4>1|SALT=00112233445566778899aabbccddeeff';
  const digest = new Uint8Array(
    await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical))
  );
  const fullHash = Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('');
  const proofCode = `${fullHash.slice(0, 4).toUpperCase()}-${fullHash.slice(4, 8).toUpperCase()}`;

  const ok = await verifyCommitment(canonical, proofCode);
  assert.equal(ok.valid, true);
  assert.equal(ok.proofCode, proofCode);
  assert.equal(ok.fullHash, fullHash);

  const tamperedCanonical = 'SS-V1|N=4|MAP=1>2,2>4,3>1,4>3|SALT=00112233445566778899aabbccddeeff';
  const bad = await verifyCommitment(tamperedCanonical, proofCode);
  assert.equal(bad.valid, false);
});
