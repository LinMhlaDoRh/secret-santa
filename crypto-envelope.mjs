export const VERSION_BYTE = 0x01;
const KEY_BYTES = 16;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const MIN_FRAME_BYTES = 1 + KEY_BYTES + IV_BYTES + 1 + TAG_BYTES;

const BASE64URL_REGEX = /^[A-Za-z0-9_-]*$/;
const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder('utf-8', { fatal: true });

export function encodeBase64Url(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError('encodeBase64Url expects a Uint8Array');
  }
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function decodeBase64Url(input) {
  if (typeof input !== 'string' || !BASE64URL_REGEX.test(input) || input.length % 4 === 1) {
    throw new Error('Invalid Base64URL string');
  }
  if (input.length === 0) {
    return new Uint8Array(0);
  }
  let padded = input.replace(/-/g, '+').replace(/_/g, '/');
  while (padded.length % 4 !== 0) {
    padded += '=';
  }
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function getSubtle() {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('Web Crypto API requires HTTPS or localhost.');
  }
  return subtle;
}

function validatePayload(obj) {
  if (!obj || typeof obj !== 'object') {
    throw new Error('Invalid or corrupted envelope payload');
  }
  const requiredStrings = ['e', 'b', 'd', 'g', 'r', 'p'];
  for (const field of requiredStrings) {
    if (typeof obj[field] !== 'string' || obj[field].length === 0) {
      throw new Error(`Invalid or corrupted envelope field: ${field}`);
    }
  }
  if (obj.v !== 1 || !Number.isInteger(obj.s) || obj.s < 1 || !Number.isInteger(obj.t) || obj.t < 1 || obj.s === obj.t) {
    throw new Error('Invalid or corrupted envelope slot metadata');
  }
  return obj;
}

export async function encryptEnvelope(payload) {
  validatePayload(payload);
  const subtle = getSubtle();
  const keyBytes = new Uint8Array(KEY_BYTES);
  const iv = new Uint8Array(IV_BYTES);
  globalThis.crypto.getRandomValues(keyBytes);
  globalThis.crypto.getRandomValues(iv);

  const cryptoKey = await subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['encrypt']);
  const plaintext = TEXT_ENCODER.encode(JSON.stringify(payload));
  const encryptedBuffer = await subtle.encrypt({ name: 'AES-GCM', iv, tagLength: 128 }, cryptoKey, plaintext);
  const ciphertextWithTag = new Uint8Array(encryptedBuffer);

  const frame = new Uint8Array(1 + KEY_BYTES + IV_BYTES + ciphertextWithTag.length);
  frame[0] = VERSION_BYTE;
  frame.set(keyBytes, 1);
  frame.set(iv, 1 + KEY_BYTES);
  frame.set(ciphertextWithTag, 1 + KEY_BYTES + IV_BYTES);

  return encodeBase64Url(frame);
}

export async function decryptEnvelope(token) {
  if (typeof token !== 'string' || token.trim().length === 0) {
    throw new Error('Missing sealed envelope token');
  }
  const trimmed = token.trim();

  let frame;
  try {
    frame = decodeBase64Url(trimmed);
  } catch {
    throw new Error('Invalid or corrupted envelope link');
  }

  if (frame.length < MIN_FRAME_BYTES) {
    throw new Error('Invalid or corrupted envelope link');
  }

  if (frame[0] !== VERSION_BYTE) {
    throw new Error(`Unsupported envelope version: ${frame[0]}`);
  }

  const keyBytes = frame.slice(1, 1 + KEY_BYTES);
  const iv = frame.slice(1 + KEY_BYTES, 1 + KEY_BYTES + IV_BYTES);
  const ciphertextWithTag = frame.slice(1 + KEY_BYTES + IV_BYTES);

  const subtle = getSubtle();
  let plaintextBuffer;
  try {
    const cryptoKey = await subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['decrypt']);
    plaintextBuffer = await subtle.decrypt(
      { name: 'AES-GCM', iv, tagLength: 128 },
      cryptoKey,
      ciphertextWithTag
    );
  } catch {
    throw new Error('Invalid or corrupted envelope link (decryption failed)');
  }

  let parsed;
  try {
    const json = TEXT_DECODER.decode(new Uint8Array(plaintextBuffer));
    parsed = JSON.parse(json);
  } catch {
    throw new Error('Invalid or corrupted envelope payload');
  }

  return validatePayload(parsed);
}

export async function verifyCommitment(canonicalString, expectedProofCode) {
  if (typeof canonicalString !== 'string' || canonicalString.length === 0) {
    throw new Error('Canonical proof string is required');
  }
  const subtle = getSubtle();
  const digest = new Uint8Array(await subtle.digest('SHA-256', TEXT_ENCODER.encode(canonicalString)));
  const fullHash = Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('');
  const proofCode = `${fullHash.slice(0, 4).toUpperCase()}-${fullHash.slice(4, 8).toUpperCase()}`;
  const normalizedExpected = typeof expectedProofCode === 'string' ? expectedProofCode.trim().toUpperCase() : '';
  return {
    valid: normalizedExpected.length > 0 && proofCode === normalizedExpected,
    proofCode,
    fullHash,
  };
}
