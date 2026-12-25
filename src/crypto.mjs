// Hybrid post-quantum envelope encryption.
//
// Key establishment: X25519 (classical) + ML-KEM-1024 (FIPS 203, NIST
// category 5). Both shared secrets are fed to HKDF-SHA-512 together with a
// transcript hash, so breaking the envelope requires breaking BOTH the
// classical and the post-quantum component (harvest-now-decrypt-later
// resistant as long as ML-KEM-1024 holds).
// Bulk encryption: XChaCha20-Poly1305 with a random 24-byte nonce and the
// full header bound as associated data.
// Sender authentication: ML-DSA-87 (FIPS 204, category 5) signature over the
// header + ciphertext. Unsigned or mis-signed envelopes are rejected.
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { randomBytes, concatBytes } from '@noble/hashes/utils.js';

export const SUITE = 'X25519+ML-KEM-1024/HKDF-SHA512/XChaCha20-Poly1305+ML-DSA-87';
const enc = new TextEncoder();
const dec = new TextDecoder();
export const b64 = (u8) => Buffer.from(u8).toString('base64url');
// Strict base64url: Node's decoder silently ignores invalid characters and
// accepts non-canonical encodings, which makes the same bytes representable
// by many strings (replay-cache and pinning confusion). Reject anything that
// does not re-encode to itself.
export const unb64 = (s, expectedLength) => {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s)) throw new Error('invalid base64url');
  const bytes = new Uint8Array(Buffer.from(s, 'base64url'));
  if (b64(bytes) !== s) throw new Error('non-canonical base64url');
  if (expectedLength !== undefined && bytes.length !== expectedLength) {
    throw new Error(`invalid length: expected ${expectedLength} bytes, got ${bytes.length}`);
  }
  return bytes;
};
// Canonical JSON (keys sorted recursively) so a fingerprint depends only on
// the bundle contents, never on the key order of the file it was loaded from.
const canonical = (value) => {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value);
};
export const fingerprint = (publicBundle) =>
  Buffer.from(sha3_256(enc.encode(canonical(publicBundle)))).toString('hex')
    .replace(/(.{4})/g, '$1 ').trim();

const PUBLIC_LENGTHS = { mlKem1024: 1568, x25519: 32, mlDsa87: 2592 };
const SECRET_LENGTHS = { mlKem1024: 3168, x25519: 32, mlDsa87: 4896 };
function validatePublicBundle(bundle) {
  if (!bundle || typeof bundle !== 'object') throw new Error('public bundle required');
  if (bundle.suite !== SUITE) throw new Error('unsupported suite in public bundle');
  for (const [field, length] of Object.entries(PUBLIC_LENGTHS)) unb64(bundle[field], length);
  return bundle;
}
function validateSecret(secret, fields) {
  if (!secret || typeof secret !== 'object') throw new Error('secret bundle required');
  for (const field of fields) unb64(secret[field], SECRET_LENGTHS[field]);
}

export function generateIdentity() {
  const kem = ml_kem1024.keygen();
  const x = x25519.keygen();
  const dsa = ml_dsa87.keygen();
  return {
    public: {
      suite: SUITE,
      mlKem1024: b64(kem.publicKey),
      x25519: b64(x.publicKey),
      mlDsa87: b64(dsa.publicKey),
    },
    secret: {
      mlKem1024: b64(kem.secretKey),
      x25519: b64(x.secretKey),
      mlDsa87: b64(dsa.secretKey),
    },
  };
}

function deriveKey({ kemSecret, xSecret, transcript }) {
  const ikm = concatBytes(kemSecret, xSecret);
  const salt = sha3_256(transcript);
  try {
    return hkdf(sha512, ikm, salt, enc.encode(`muse-connector-pq/v1/${SUITE}`), 32);
  } finally {
    ikm.fill(0);
  }
}

// Seal `plaintext` (Uint8Array) for `recipientPublic`, signed by `sender`.
// `context` is a short purpose string bound into the AAD, e.g. "cookie-sync".
export function seal(plaintext, recipientPublic, sender, context = 'data') {
  validatePublicBundle(recipientPublic);
  validatePublicBundle(sender?.public);
  validateSecret(sender?.secret, ['mlDsa87']);
  if (typeof context !== 'string' || context.length === 0 || context.length > 128) {
    throw new Error('context must be a short string');
  }
  const kemEnc = ml_kem1024.encapsulate(unb64(recipientPublic.mlKem1024, 1568));
  const eph = x25519.keygen();
  let xSecret; let key;
  try {
    xSecret = x25519.getSharedSecret(eph.secretKey, unb64(recipientPublic.x25519, 32));
    const header = {
      v: 1,
      suite: SUITE,
      context,
      ts: Date.now(),
      msgId: b64(randomBytes(16)),
      sender: fingerprint(sender.public),
      recipient: fingerprint(recipientPublic),
      kemCiphertext: b64(kemEnc.cipherText),
      ephemeralX25519: b64(eph.publicKey),
      nonce: b64(randomBytes(24)),
    };
    const headerBytes = enc.encode(JSON.stringify(header));
    key = deriveKey({
      kemSecret: kemEnc.sharedSecret,
      xSecret,
      transcript: concatBytes(headerBytes, unb64(recipientPublic.mlKem1024, 1568), unb64(recipientPublic.x25519, 32)),
    });
    const ciphertext = xchacha20poly1305(key, unb64(header.nonce, 24), headerBytes).encrypt(plaintext);
    const signature = ml_dsa87.sign(concatBytes(headerBytes, ciphertext), unb64(sender.secret.mlDsa87, 4896));
    return { header, ciphertext: b64(ciphertext), signature: b64(signature) };
  } finally {
    key?.fill(0); kemEnc.sharedSecret.fill(0); xSecret?.fill(0); eph.secretKey.fill(0);
  }
}

// Open an envelope addressed to `recipient` (full identity), requiring a valid
// signature from `senderPublic`. Throws on any tampering, wrong recipient,
// wrong sender, wrong context, or stale timestamp (default max age 10 min;
// pass maxAgeMs: Infinity for at-rest data).
export function open(envelope, recipient, senderPublic, { context = 'data', maxAgeMs = 10 * 60_000, seen = null } = {}) {
  validatePublicBundle(recipient?.public);
  validatePublicBundle(senderPublic);
  validateSecret(recipient?.secret, ['mlKem1024', 'x25519']);
  const { header } = envelope ?? {};
  if (!header || typeof header !== 'object' || Array.isArray(header)) throw new Error('unsupported envelope');
  if (header.v !== 1 || header.suite !== SUITE) throw new Error('unsupported envelope');
  if (header.context !== context) throw new Error('context mismatch');
  if (header.recipient !== fingerprint(recipient.public)) throw new Error('not addressed to this machine');
  if (header.sender !== fingerprint(senderPublic)) throw new Error('unexpected sender');
  // A non-numeric ts would make the age comparison NaN and silently bypass
  // the replay window; require a finite number explicitly.
  if (typeof header.ts !== 'number' || !Number.isFinite(header.ts)) throw new Error('invalid timestamp');
  if (Math.abs(Date.now() - header.ts) > maxAgeMs) throw new Error('stale envelope (replay window)');
  const kemCiphertext = unb64(header.kemCiphertext, 1568);
  const ephemeralX25519 = unb64(header.ephemeralX25519, 32);
  const nonce = unb64(header.nonce, 24);
  if (header.msgId !== undefined) unb64(header.msgId, 16);
  const headerBytes = enc.encode(JSON.stringify(header));
  const ciphertext = unb64(envelope.ciphertext);
  const signature = unb64(envelope.signature, 4627);
  const ok = ml_dsa87.verify(signature, concatBytes(headerBytes, ciphertext), unb64(senderPublic.mlDsa87, 2592));
  if (!ok) throw new Error('signature verification failed');
  // Replay defence inside the timestamp window: callers that execute side
  // effects (tool calls, cookie sync) pass a persistent Set; each envelope
  // may then be opened at most once. Keyed on the signature hash so even
  // pre-msgId envelopes are covered.
  let replayId;
  if (seen) {
    replayId = Buffer.from(sha3_256(signature)).toString('hex');
    if (seen.has(replayId)) throw new Error('replayed envelope');
  }
  let kemSecret; let xSecret; let key;
  try {
    kemSecret = ml_kem1024.decapsulate(kemCiphertext, unb64(recipient.secret.mlKem1024, 3168));
    xSecret = x25519.getSharedSecret(unb64(recipient.secret.x25519, 32), ephemeralX25519);
    key = deriveKey({
      kemSecret, xSecret,
      transcript: concatBytes(headerBytes, unb64(recipient.public.mlKem1024, 1568), unb64(recipient.public.x25519, 32)),
    });
    const plaintext = xchacha20poly1305(key, nonce, headerBytes).decrypt(ciphertext);
    if (seen) seen.add(replayId);
    return plaintext;
  } finally {
    key?.fill(0); kemSecret?.fill(0); xSecret?.fill(0);
  }
}

export const sealJSON = (obj, recipientPublic, sender, context) =>
  seal(enc.encode(JSON.stringify(obj)), recipientPublic, sender, context);
export const openJSON = (envelope, recipient, senderPublic, opts) =>
  JSON.parse(dec.decode(open(envelope, recipient, senderPublic, opts)));
