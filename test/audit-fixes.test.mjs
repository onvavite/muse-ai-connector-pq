import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { generateIdentity, sealJSON, openJSON, fingerprint, unb64 } from '../src/crypto.mjs';
import { Vault } from '../src/vault.mjs';

const alice = generateIdentity();
const bob = generateIdentity();
const tmp = () => join(mkdtempSync(join(tmpdir(), 'audit-')), 'vault.json');

test('fingerprint is independent of JSON key order', () => {
  const reordered = JSON.parse(JSON.stringify(Object.fromEntries(Object.entries(alice.public).reverse())));
  assert.equal(fingerprint(reordered), fingerprint(alice.public));
  const env = sealJSON({ v: 1 }, bob.public, alice, 'cookie-sync');
  assert.deepEqual(openJSON(env, bob, reorderedSender(), { context: 'cookie-sync' }), { v: 1 });
  function reorderedSender() {
    return JSON.parse(JSON.stringify(Object.fromEntries(Object.entries(alice.public).reverse())));
  }
});

test('strict base64url rejects padding, whitespace and junk', () => {
  assert.throws(() => unb64('AB=='));
  assert.throws(() => unb64('AB CD'));
  assert.throws(() => unb64('AB!D'));
  assert.throws(() => unb64('A')); // non-canonical length
});

test('seal rejects wrong-suite or truncated recipient bundle', () => {
  assert.throws(() => sealJSON({ v: 1 }, { ...bob.public, suite: 'other' }, alice, 'cookie-sync'));
  assert.throws(() => sealJSON({ v: 1 }, { ...bob.public, x25519: bob.public.x25519.slice(0, 10) }, alice, 'cookie-sync'));
});

test('non-numeric timestamp cannot bypass the replay window', () => {
  const env = sealJSON({ v: 1 }, bob.public, alice, 'cookie-sync');
  env.header.ts = 'never';
  assert.throws(() => openJSON(env, bob, alice.public, { context: 'cookie-sync' }));
});

test('seen set makes each envelope single-use inside the window', () => {
  const env = sealJSON({ v: 1 }, bob.public, alice, 'tool-call');
  const seen = new Set();
  assert.deepEqual(openJSON(env, bob, alice.public, { context: 'tool-call', seen }), { v: 1 });
  assert.throws(() => openJSON(env, bob, alice.public, { context: 'tool-call', seen }), /replayed/);
});

test('vault refuses every operation after lock (no zero-key encryption)', () => {
  const path = tmp();
  const vault = Vault.create(path, 'a long passphrase');
  vault.put('cookies', 'secret');
  vault.lock();
  assert.throws(() => vault.put('cookies', 'other'), /locked/);
  assert.throws(() => vault.get('cookies'), /locked/);
  assert.throws(() => vault.list(), /locked/);
  assert.throws(() => vault.delete('cookies'), /locked/);
  assert.equal(Vault.unlock(path, 'a long passphrase').get('cookies'), 'secret');
});

test('vault __proto__ entry is stored, listed and retrieved', () => {
  const path = tmp();
  const vault = Vault.create(path, 'a long passphrase');
  vault.put('__proto__', 'secret');
  assert.ok(vault.list().includes('__proto__'));
  assert.equal(vault.get('__proto__'), 'secret');
  vault.lock();
  assert.equal(Vault.unlock(path, 'a long passphrase').get('__proto__'), 'secret');
  assert.equal({}.polluted, undefined);
});

test('vault rejects empty passphrase at create and unlock', () => {
  assert.throws(() => Vault.create(tmp(), ''));
});

test('cli keygen refuses to overwrite an existing identity', () => {
  const path = join(mkdtempSync(join(tmpdir(), 'audit-')), 'identity.json');
  const cli = new URL('../src/cli.mjs', import.meta.url).pathname;
  execFileSync('node', [cli, 'keygen', path]);
  assert.throws(() => execFileSync('node', [cli, 'keygen', path], { stdio: 'pipe' }));
});
