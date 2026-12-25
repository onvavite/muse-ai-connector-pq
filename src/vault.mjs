// Encrypted-at-rest vault for session material (cookies, tokens).
//
// The vault file contains ONLY ciphertext: a random 32-byte vault key wrapped
// by a key derived from the operator passphrase with scrypt (N=2^17, r=8, p=1),
// entries encrypted with XChaCha20-Poly1305, entry names bound as AAD so
// entries cannot be swapped between slots. Files are written atomically with
// mode 0600. Plaintext exists only in memory, only while unlocked.
import { scryptSync, randomBytes as nodeRandom } from 'node:crypto';
import { readFileSync, writeFileSync, renameSync, chmodSync, existsSync } from 'node:fs';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { b64, unb64 } from './crypto.mjs';

const enc = new TextEncoder();
const dec = new TextDecoder();
const SCRYPT = { N: 131072, r: 8, p: 1, maxmem: 256 * 1024 * 1024 };

function passphraseKey(passphrase, salt) {
  return new Uint8Array(scryptSync(passphrase, salt, 32, SCRYPT));
}

export class Vault {
  #key; #path; #salt; #wrapped; #entries;
  constructor(path, key, salt, wrapped, entries) {
    this.#path = path; this.#key = key; this.#salt = salt;
    this.#wrapped = wrapped; this.#entries = entries;
  }
  static create(path, passphrase) {
    if (existsSync(path)) throw new Error('vault already exists');
    const salt = randomBytes(32);
    const vaultKey = randomBytes(32);
    const wrapNonce = randomBytes(24);
    const wrapped = {
      nonce: b64(wrapNonce),
      ciphertext: b64(xchacha20poly1305(passphraseKey(passphrase, salt), wrapNonce, enc.encode('vault-key')).encrypt(vaultKey)),
    };
    const vault = new Vault(path, vaultKey, salt, wrapped, {});
    vault.#save();
    return vault;
  }
  static unlock(path, passphrase) {
    const raw = JSON.parse(readFileSync(path, 'utf8'));
    if (raw.v !== 1) throw new Error('unsupported vault version');
    const salt = unb64(raw.salt);
    const vaultKey = xchacha20poly1305(
      passphraseKey(passphrase, salt), unb64(raw.wrapped.nonce), enc.encode('vault-key'),
    ).decrypt(unb64(raw.wrapped.ciphertext)); // throws on wrong passphrase
    return new Vault(path, vaultKey, salt, raw.wrapped, raw.entries ?? {});
  }
  #save() {
    const tmp = `${this.#path}.tmp-${nodeRandom(6).toString('hex')}`;
    writeFileSync(tmp, JSON.stringify({
      v: 1, kdf: 'scrypt N=131072 r=8 p=1', salt: b64(this.#salt),
      wrapped: this.#wrapped, entries: this.#entries,
    }, null, 2), { mode: 0o600 });
    renameSync(tmp, this.#path);
    chmodSync(this.#path, 0o600);
  }
  put(name, value) {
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
    const entry = this.#entries[name];
    if (!entry) return undefined;
    return dec.decode(xchacha20poly1305(this.#key, unb64(entry.nonce), enc.encode(`entry:${name}`))
      .decrypt(unb64(entry.ciphertext)));
  }
  list() { return Object.keys(this.#entries); }
  delete(name) { delete this.#entries[name]; this.#save(); }
  lock() { this.#key.fill(0); }
}
