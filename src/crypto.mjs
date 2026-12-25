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
export const unb64 = (s) => new Uint8Array(Buffer.from(s, 'base64url'));
export const fingerprint = (publicBundle) =>
  Buffer.from(sha3_256(enc.encode(JSON.stringify(publicBundle)))).toString('hex')
    .replace(/(.{4})/g, '$1 ').trim();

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
  return hkdf(sha512, ikm, salt, enc.encode(`muse-connector-pq/v1/${SUITE}`), 32);
}

// Seal `plaintext` (Uint8Array) for `recipientPublic`, signed by `sender`.
// `context` is a short purpose string bound into the AAD, e.g. "cookie-sync".
export function seal(plaintext, recipientPublic, sender, context = 'data') {
  const kemEnc = ml_kem1024.encapsulate(unb64(recipientPublic.mlKem1024));
  const eph = x25519.keygen();
  const xSecret = x25519.getSharedSecret(eph.secretKey, unb64(recipientPublic.x25519));
  const header = {
    v: 1,
    suite: SUITE,
    context,
    ts: Date.now(),
    sender: fingerprint(sender.public),
    recipient: fingerprint(recipientPublic),
    kemCiphertext: b64(kemEnc.cipherText),
    ephemeralX25519: b64(eph.publicKey),
    nonce: b64(randomBytes(24)),
  };
  const headerBytes = enc.encode(JSON.stringify(header));
  const key = deriveKey({
    kemSecret: kemEnc.sharedSecret,
    xSecret,
    transcript: concatBytes(headerBytes, unb64(recipientPublic.mlKem1024), unb64(recipientPublic.x25519)),
  });
  const ciphertext = xchacha20poly1305(key, unb64(header.nonce), headerBytes).encrypt(plaintext);
  const signature = ml_dsa87.sign(concatBytes(headerBytes, ciphertext), unb64(sender.secret.mlDsa87));
  key.fill(0); kemEnc.sharedSecret.fill(0); xSecret.fill(0); eph.secretKey.fill(0);
  return { header, ciphertext: b64(ciphertext), signature: b64(signature) };
}

// Open an envelope addressed to `recipient` (full identity), requiring a valid
// signature from `senderPublic`. Throws on any tampering, wrong recipient,
// wrong sender, wrong context, or stale timestamp (default max age 10 min;
// pass maxAgeMs: Infinity for at-rest data).
export function open(envelope, recipient, senderPublic, { context = 'data', maxAgeMs = 10 * 60_000 } = {}) {
  const { header } = envelope;
  if (header.v !== 1 || header.suite !== SUITE) throw new Error('unsupported envelope');
  if (header.context !== context) throw new Error('context mismatch');
  if (header.recipient !== fingerprint(recipient.public)) throw new Error('not addressed to this machine');
  if (header.sender !== fingerprint(senderPublic)) throw new Error('unexpected sender');
  if (Math.abs(Date.now() - header.ts) > maxAgeMs) throw new Error('stale envelope (replay window)');
  const headerBytes = enc.encode(JSON.stringify(header));
  const ciphertext = unb64(envelope.ciphertext);
  const ok = ml_dsa87.verify(unb64(envelope.signature), concatBytes(headerBytes, ciphertext), unb64(senderPublic.mlDsa87));
  if (!ok) throw new Error('signature verification failed');
  const kemSecret = ml_kem1024.decapsulate(unb64(header.kemCiphertext), unb64(recipient.secret.mlKem1024));
  const xSecret = x25519.getSharedSecret(unb64(recipient.secret.x25519), unb64(header.ephemeralX25519));
  const key = deriveKey({
    kemSecret, xSecret,
    transcript: concatBytes(headerBytes, unb64(recipient.public.mlKem1024), unb64(recipient.public.x25519)),
  });
  try {
    return xchacha20poly1305(key, unb64(header.nonce), headerBytes).decrypt(ciphertext);
  } finally {
    key.fill(0); kemSecret.fill(0); xSecret.fill(0);
  }
}

export const sealJSON = (obj, recipientPublic, sender, context) =>
  seal(enc.encode(JSON.stringify(obj)), recipientPublic, sender, context);
export const openJSON = (envelope, recipient, senderPublic, opts) =>
  JSON.parse(dec.decode(open(envelope, recipient, senderPublic, opts)));
