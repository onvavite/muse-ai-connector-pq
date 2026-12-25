#!/usr/bin/env node
// Deployable bridge service: one process per machine.
//
// Loads a local identity and a pinned peer public bundle (file paths in
// argv, secret material never in argv), instantiates createBridge with a
// health-check onPrompt handler, and exposes the same JSON-RPC 2.0 stdio
// relay surface as the bridge CLI mode:
//   stdin/stdout lines: session/new, session/prompt, session/close,
//     tool/result, cookie/sync, peer/envelope (relay ingress)
//   outbound notifications: peer/envelope, peer/rejected (relay egress)
//
// The health handler calls no external service. It answers every prompt
// with hostname, uptime, timestamp and a truncated echo, inside the sealed
// 'chat' envelope, so a successful roundtrip proves the full PQ path:
// pinning, ML-DSA-87 signature, hybrid ML-KEM-1024 + X25519 decryption.
import { readFileSync } from 'node:fs';
import { hostname } from 'node:os';
import { createInterface } from 'node:readline';
import { createBridge } from '../src/bridge.mjs';

export function healthHandler({ startedAt = Date.now() } = {}) {
  return async ({ prompt }) => {
    const echo = String(prompt ?? '').slice(0, 80);
    return {
      text: [
        'health ok',
        `host=${hostname()}`,
        `uptime_s=${Math.floor((Date.now() - startedAt) / 1000)}`,
        `ts=${new Date().toISOString()}`,
        `echo=${echo}`,
      ].join(' '),
    };
  };
}

// Testable service factory: transport is injected (memory pair in tests,
// stdio relay in main). Returns the bridge API unchanged.
export function createService({ identity, peerPublic, transport, logger = null, timeoutMs } = {}) {
  return createBridge({
    identity,
    peerPublic,
    transport,
    onPrompt: healthHandler(),
    logger,
    ...(timeoutMs ? { timeoutMs } : {}),
  });
}

async function main() {
  const [identityPath, peerPath] = process.argv.slice(2);
  if (!identityPath || !peerPath) {
    console.error('usage: node deploy/bridge-service.mjs <identity.json> <peer-public.json>');
    process.exit(2);
  }
  const identity = JSON.parse(readFileSync(identityPath, 'utf8'));
  const peerRaw = JSON.parse(readFileSync(peerPath, 'utf8'));
  const transport = {
    handler: null,
    send(frame) {
      const msg = JSON.parse(frame);
      const method = msg.method === 'envelope' ? 'peer/envelope' : 'peer/rejected';
      process.stdout.write(`${JSON.stringify({ jsonrpc: '2.0', method, params: msg.params })}\n`);
    },
    onMessage(handler) { this.handler = handler; },
  };
  const service = createService({
    identity,
    peerPublic: peerRaw.public ?? peerRaw,
    transport,
    logger: (line) => console.error(line),
  });
  console.error(`bridge-service ready self=${service.fingerprint} peer=${service.peerFingerprint}`);
  const shutdown = () => process.exit(0);
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
  const rl = createInterface({ input: process.stdin });
  for await (const line of rl) {
    if (!line.trim()) continue;
    const response = await service.handleLocal(line);
    if (response) process.stdout.write(`${JSON.stringify(response)}\n`);
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((err) => { console.error(`bridge-service fatal: ${err.message}`); process.exit(1); });
}
