// ACP-like bridge over sealed envelopes.
//
// Local side: JSON-RPC 2.0, one JSON object per line (stdio in CLI mode,
// handleLocal() in-process). Methods: session/new, session/prompt,
// session/close, tool/result, cookie/sync, peer/envelope (relay ingress).
//
// Peer side: every payload that leaves this process is a sealed envelope
// from src/crypto.mjs (X25519 + ML-KEM-1024, ML-DSA-87 signed), with the
// context bound into the AAD: 'chat' for prompts and replies, 'tool-call'
// for tool results, 'cookie-sync' for session material. The transport only
// ever sees { method: 'envelope', params: { envelope } } frames and
// content-free rejection notices. Plaintext exists only in memory, is never
// written to disk, and is never passed to the logger (event names and
// truncated fingerprints only).
//
// Pinning: inbound envelopes are opened exclusively against the pinned
// peerPublic bundle. Anything else (wrong sender, tampering, stale,
// context confusion) is rejected with a hash-only notice so the legitimate
// sender can fail its pending call fast instead of timing out.
import { randomUUID, createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { sealJSON, openJSON, fingerprint } from './crypto.mjs';

const CONTEXTS = new Set(['chat', 'tool-call', 'cookie-sync']);
const envelopeHash = (envelope) =>
  createHash('sha3-256').update(JSON.stringify(envelope)).digest('hex');

export class BridgeError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}

// In-memory transport pair for tests and embedding. Records every frame so
// callers can audit that no plaintext crossed the wire.
export function createMemoryTransportPair() {
  const make = () => ({
    frames: [],
    handler: null,
    peer: null,
    send(frame) {
      const text = typeof frame === 'string' ? frame : JSON.stringify(frame);
      this.frames.push(text);
      const peer = this.peer;
      queueMicrotask(() => peer.handler?.(text));
    },
    onMessage(handler) { this.handler = handler; },
  });
  const a = make(); const b = make();
  a.peer = b; b.peer = a;
  return [a, b];
}

export function createBridge({
  identity,
  peerPublic,
  transport,
  onPrompt = null,       // async ({sessionId, prompt}) => string | {text}
  onToolResult = null,   // async ({sessionId, toolCallId, result}) => void
  onCookieSync = null,   // async (cookies) => void
  onEvent = null,        // ({type, ...meta}) => void, never receives payloads
  logger = null,         // (line) => void, event names + fingerprints only
  timeoutMs = 30_000,
} = {}) {
  if (!identity?.public || !identity?.secret) throw new BridgeError(-32602, 'identity required');
  if (!peerPublic?.mlKem1024) throw new BridgeError(-32602, 'pinned peerPublic required');
  if (!transport?.send || !transport?.onMessage) throw new BridgeError(-32602, 'transport required');

  const selfFp = fingerprint(identity.public);
  const peerFp = fingerprint(peerPublic);
  const sessions = new Map();       // local sessionId -> {id, createdAt, prompts, toolResults: []}
  const remoteSessions = new Map(); // peer sessionId -> {id, prompts, toolResults: []}
  const pending = new Map();        // correlationId -> {resolve, reject, timer, envelopeHash, sessionId}
  const stats = { sent: 0, received: 0, rejected: 0 };

  const log = (event) => logger?.(`bridge ${event} self=${selfFp.slice(0, 9)} peer=${peerFp.slice(0, 9)}`);
  const emit = (type, meta = {}) => { log(type); onEvent?.({ type, ...meta }); };

  function sendEnvelope(payload, context) {
    const envelope = sealJSON(payload, peerPublic, identity, context);
    stats.sent += 1;
    transport.send(JSON.stringify({ jsonrpc: '2.0', method: 'envelope', params: { envelope } }));
    return envelope;
  }

  function rejectFrame(envelope, reason) {
    stats.rejected += 1;
    emit('envelope-rejected', { reason });
    transport.send(JSON.stringify({
      jsonrpc: '2.0', method: 'envelope/rejected',
      params: { envelopeHash: envelope ? envelopeHash(envelope) : null, reason },
    }));
  }

  async function handleEnvelope(envelope) {
    const context = envelope?.header?.context;
    if (!CONTEXTS.has(context)) return rejectFrame(envelope, 'unknown-context');
    let payload;
    try {
      // Pinning lives here: open() requires the sender fingerprint and the
      // ML-DSA-87 signature to match the pinned peerPublic exactly.
      payload = openJSON(envelope, identity, peerPublic, { context });
    } catch {
      return rejectFrame(envelope, 'unpinned-or-invalid');
    }
    stats.received += 1;

    if (payload.type === 'prompt' && context === 'chat') {
      let remote = remoteSessions.get(payload.sessionId);
      if (!remote) {
        remote = { id: payload.sessionId, prompts: 0, toolResults: [] };
        remoteSessions.set(payload.sessionId, remote);
      }
      remote.prompts += 1;
      emit('prompt-received', { sessionId: payload.sessionId });
      let text;
      try {
        const reply = onPrompt
          ? await onPrompt({ sessionId: payload.sessionId, prompt: payload.prompt })
          : { text: '' };
        text = typeof reply === 'string' ? reply : (reply?.text ?? '');
      } catch {
        text = '';
        emit('prompt-handler-error', { sessionId: payload.sessionId });
      }
      sendEnvelope({
        type: 'prompt-result', correlationId: payload.correlationId,
        sessionId: payload.sessionId, text,
      }, 'chat');
      return;
    }

    if (payload.type === 'prompt-result' && context === 'chat') {
      const entry = pending.get(payload.correlationId);
      if (entry && entry.sessionId === payload.sessionId) {
        pending.delete(payload.correlationId);
        clearTimeout(entry.timer);
        emit('prompt-result-received', { sessionId: payload.sessionId });
        entry.resolve({ sessionId: payload.sessionId, text: payload.text });
      } else {
        emit('prompt-result-orphan', { sessionId: payload.sessionId });
      }
      return;
    }

    if (payload.type === 'tool-result' && context === 'tool-call') {
      let remote = remoteSessions.get(payload.sessionId);
      if (!remote) {
        remote = { id: payload.sessionId, prompts: 0, toolResults: [] };
        remoteSessions.set(payload.sessionId, remote);
      }
      remote.toolResults.push({ toolCallId: payload.toolCallId, result: payload.result });
      emit('tool-result-received', { sessionId: payload.sessionId, toolCallId: payload.toolCallId });
      await onToolResult?.({
        sessionId: payload.sessionId, toolCallId: payload.toolCallId, result: payload.result,
      });
      return;
    }

    if (payload.type === 'cookie-sync' && context === 'cookie-sync') {
      emit('cookie-sync-received');
      await onCookieSync?.(payload.cookies);
      sendEnvelope({ type: 'cookie-sync-ack', correlationId: payload.correlationId }, 'cookie-sync');
      return;
    }

    if (payload.type === 'cookie-sync-ack' && context === 'cookie-sync') {
      const entry = pending.get(payload.correlationId);
      if (entry) {
        pending.delete(payload.correlationId);
        clearTimeout(entry.timer);
        entry.resolve({ ok: true });
      }
      return;
    }

    rejectFrame(envelope, 'unknown-payload');
  }

  function handleTransportFrame(frame) {
    let msg;
    try { msg = JSON.parse(frame); } catch { return rejectFrame(null, 'malformed-frame'); }
    if (msg.method === 'envelope' && msg.params?.envelope) {
      return handleEnvelope(msg.params.envelope);
    }
    if (msg.method === 'envelope/rejected') {
      const hash = msg.params?.envelopeHash;
      for (const [correlationId, entry] of pending) {
        if (entry.envelopeHash === hash) {
          pending.delete(correlationId);
          clearTimeout(entry.timer);
          emit('envelope-rejected-by-peer', { reason: msg.params?.reason });
          entry.reject(new BridgeError(-32001, `envelope rejected by peer: ${msg.params?.reason ?? 'unknown'}`));
        }
      }
      return undefined;
    }
    return rejectFrame(null, 'unknown-frame');
  }
  transport.onMessage((frame) => { void handleTransportFrame(frame); });

  function awaitReply(correlationId, sessionId, envelope) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(correlationId);
        reject(new BridgeError(-32002, 'peer reply timeout'));
      }, timeoutMs);
      timer.unref?.();
      pending.set(correlationId, {
        resolve, reject, timer, sessionId, envelopeHash: envelopeHash(envelope),
      });
    });
  }

  const api = {
    stats,
    fingerprint: selfFp,
    peerFingerprint: peerFp,
    sessions: () => [...sessions.keys()],
    remoteSessions: () => [...remoteSessions.values()].map((s) => ({
      id: s.id, prompts: s.prompts, toolResults: s.toolResults.length,
    })),

    newSession() {
      const sessionId = randomUUID();
      sessions.set(sessionId, { id: sessionId, createdAt: Date.now(), prompts: 0, toolResults: [] });
      emit('session-new', { sessionId });
      return { sessionId };
    },

    async prompt(sessionId, prompt) {
      const session = sessions.get(sessionId);
      if (!session) throw new BridgeError(-32602, 'unknown session');
      session.prompts += 1;
      const correlationId = randomUUID();
      const envelope = sendEnvelope(
        { type: 'prompt', correlationId, sessionId, prompt }, 'chat',
      );
      emit('prompt-sent', { sessionId });
      return awaitReply(correlationId, sessionId, envelope);
    },

    toolResult(sessionId, toolCallId, result) {
      if (!sessions.has(sessionId) && !remoteSessions.has(sessionId)) {
        throw new BridgeError(-32602, 'unknown session');
      }
      sendEnvelope({ type: 'tool-result', sessionId, toolCallId, result }, 'tool-call');
      emit('tool-result-sent', { sessionId, toolCallId });
      return { ok: true };
    },

    async cookieSync(cookies) {
      const correlationId = randomUUID();
      const envelope = sendEnvelope({ type: 'cookie-sync', correlationId, cookies }, 'cookie-sync');
      emit('cookie-sync-sent');
      return awaitReply(correlationId, null, envelope);
    },

    closeSession(sessionId) {
      const existed = sessions.delete(sessionId);
      emit('session-close', { sessionId });
      return { ok: existed };
    },

    // Local JSON-RPC 2.0 entry point. Accepts an object or a JSON line,
    // returns a response object (or null for notifications).
    async handleLocal(input) {
      let msg;
      try { msg = typeof input === 'string' ? JSON.parse(input) : input; }
      catch { return { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } }; }
      const { id = null, method, params = {} } = msg ?? {};
      try {
        let result;
        switch (method) {
          case 'session/new': result = api.newSession(); break;
          case 'session/prompt': result = await api.prompt(params.sessionId, params.prompt); break;
          case 'session/close': result = api.closeSession(params.sessionId); break;
          case 'tool/result': result = api.toolResult(params.sessionId, params.toolCallId, params.result); break;
          case 'cookie/sync': result = await api.cookieSync(params.cookies); break;
          case 'peer/envelope':
            // Relay ingress: the host hands us a frame received from the peer.
            await handleTransportFrame(JSON.stringify({
              jsonrpc: '2.0', method: 'envelope', params: { envelope: params.envelope },
            }));
            result = { ok: true };
            break;
          default: throw new BridgeError(-32601, `method not found: ${method}`);
        }
        return id === null ? null : { jsonrpc: '2.0', id, result };
      } catch (err) {
        return {
          jsonrpc: '2.0', id,
          error: { code: err.code ?? -32603, message: err.message ?? 'internal error' },
        };
      }
    },
  };
  return api;
}

// CLI mode: node src/bridge.mjs <identity.json> <peer-public.json>
// Local JSON-RPC 2.0 lines on stdin/stdout. Outbound peer envelopes are
// emitted as { method: 'peer/envelope', params: { envelope } } notifications
// for the host to relay; inbound ones arrive via the peer/envelope method.
// Only file paths travel in argv, never secret material.
async function main() {
  const [identityPath, peerPath] = process.argv.slice(2);
  if (!identityPath || !peerPath) {
    console.error('usage: node src/bridge.mjs <identity.json> <peer-public.json>');
    process.exit(2);
  }
  const identity = JSON.parse(readFileSync(identityPath, 'utf8'));
  const peerRaw = JSON.parse(readFileSync(peerPath, 'utf8'));
  const transport = {
    handler: null,
    send(frame) {
      const msg = JSON.parse(frame);
      if (msg.method === 'envelope') {
        process.stdout.write(`${JSON.stringify({
          jsonrpc: '2.0', method: 'peer/envelope', params: msg.params,
        })}\n`);
      } else {
        process.stdout.write(`${JSON.stringify({
          jsonrpc: '2.0', method: 'peer/rejected', params: msg.params,
        })}\n`);
      }
    },
    onMessage(handler) { this.handler = handler; },
  };
  const bridge = createBridge({
    identity, peerPublic: peerRaw.public ?? peerRaw, transport,
    logger: (line) => console.error(line),
  });
  const rl = createInterface({ input: process.stdin });
  for await (const line of rl) {
    if (!line.trim()) continue;
    const response = await bridge.handleLocal(line);
    if (response) process.stdout.write(`${JSON.stringify(response)}\n`);
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((err) => { console.error(`bridge fatal: ${err.message}`); process.exit(1); });
}
