// Encrypted-at-rest vault for session material (cookies, tokens).
//
// The vault file contains ONLY ciphertext: a random 32-byte vault key wrapped
// by a key derived from the operator passphrase with scrypt (N=2^17, r=8, p=1),
// entries encrypted with XChaCha20-Poly1305, entry names bound as AAD so
// entries cannot be swapped between slots. Files are written atomically with
// mode 0600. Plaintext exists only in memory, only while unlocked.
import { scryptSync, randomBytes as nodeRandom } from 'node:crypto';
import { readFileSync, renameSync, chmodSync, existsSync, openSync, writeSync, fsyncSync, closeSync, linkSync, unlinkSync } from 'node:fs';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { b64, unb64 } from './crypto.mjs';

const enc = new TextEncoder();
const dec = new TextDecoder();
const SCRYPT = { N: 131072, r: 8, p: 1, maxmem: 256 * 1024 * 1024 };

function passphraseKey(passphrase, salt) {
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new Error('passphrase must be a non-empty string');
  }
  const derived = scryptSync(passphrase, salt, 32, SCRYPT);
  const copy = new Uint8Array(derived);
  derived.fill(0);
  return copy;
}
const nullProto = (obj) => Object.assign(Object.create(null), obj);

export class Vault {
  #key; #path; #salt; #wrapped; #entries; #locked = false;
  constructor(path, key, salt, wrapped, entries) {
    this.#path = path; this.#key = key; this.#salt = salt;
    this.#wrapped = wrapped; this.#entries = nullProto(entries);
  }
  static create(path, passphrase) {
    if (existsSync(path)) throw new Error('vault already exists');
    const salt = randomBytes(32);
    const vaultKey = randomBytes(32);
    const wrapNonce = randomBytes(24);
    const wrapKey = passphraseKey(passphrase, salt);
    let wrapped;
    try {
      wrapped = {
        nonce: b64(wrapNonce),
        ciphertext: b64(xchacha20poly1305(wrapKey, wrapNonce, enc.encode('vault-key')).encrypt(vaultKey)),
      };
    } finally { wrapKey.fill(0); }
    const vault = new Vault(path, vaultKey, salt, wrapped, {});
    vault.#save(true); // exclusive: never overwrite a vault created concurrently
    return vault;
  }
  static unlock(path, passphrase) {
    const raw = JSON.parse(readFileSync(path, 'utf8'));
    if (raw.v !== 1) throw new Error('unsupported vault version');
    const salt = unb64(raw.salt, 32);
    if (!raw.wrapped || typeof raw.wrapped !== 'object') throw new Error('corrupt vault');
    if (raw.entries !== undefined && (typeof raw.entries !== 'object' || raw.entries === null || Array.isArray(raw.entries))) {
      throw new Error('corrupt vault entries');
    }
    const wrapKey = passphraseKey(passphrase, salt);
    let vaultKey;
    try {
      vaultKey = xchacha20poly1305(
        wrapKey, unb64(raw.wrapped.nonce, 24), enc.encode('vault-key'),
      ).decrypt(unb64(raw.wrapped.ciphertext, 48)); // throws on wrong passphrase
    } finally { wrapKey.fill(0); }
    return new Vault(path, vaultKey, salt, raw.wrapped, raw.entries ?? {});
  }
  #save(exclusive = false) {
    const tmp = `${this.#path}.tmp-${nodeRandom(12).toString('hex')}`;
    const body = JSON.stringify({
      v: 1, kdf: 'scrypt N=131072 r=8 p=1', salt: b64(this.#salt),
      wrapped: this.#wrapped, entries: this.#entries,
    }, null, 2);
    // 'wx': never follow a pre-planted symlink or reuse a stale tmp file
    // whose permissions we do not control. fsync before rename for durability.
    const fd = openSync(tmp, 'wx', 0o600);
    try { writeSync(fd, body); fsyncSync(fd); } finally { closeSync(fd); }
    if (exclusive) {
      // link(2) fails if the destination exists: no TOCTOU overwrite window
      // between the existsSync check in create() and publication.
      try { linkSync(tmp, this.#path); } finally { unlinkSync(tmp); }
    } else {
      renameSync(tmp, this.#path);
    }
    chmodSync(this.#path, 0o600);
  }
  #assertUnlocked() { if (this.#locked) throw new Error('vault is locked'); }
  put(name, value) {
    this.#assertUnlocked();
    if (typeof name !== 'string' || name.length === 0) throw new Error('entry name required');
    const nonce = randomBytes(24);
    const plaintext = typeof value === 'string' ? enc.encode(value) : enc.encode(JSON.stringify(value));
    this.#entries[name] = {
      nonce: b64(nonce),
      ciphertext: b64(xchacha20poly1305(this.#key, nonce, enc.encode(`entry:${name}`)).encrypt(plaintext)),
      updatedAt: new Date().toISOString(),
    };
    this.#save();
  }
  get(name) {
    this.#assertUnlocked();
    const entry = this.#entries[name];
    if (!entry) return undefined;
    return dec.decode(xchacha20poly1305(this.#key, unb64(entry.nonce), enc.encode(`entry:${name}`))
      .decrypt(unb64(entry.ciphertext)));
  }
  list() { this.#assertUnlocked(); return Object.keys(this.#entries); }
  delete(name) { this.#assertUnlocked(); delete this.#entries[name]; this.#save(); }
  lock() { this.#locked = true; this.#key.fill(0); }
}
