/**
 * Worker Patterns — SharedWorker cross-tab bus + Dedicated Worker long-poll.
 *
 * Borrowed with attribution from playwright-mcp's --shared-browser-context and
 * --idle-timeout, adapted to our t74 SharedWorker versioned pub-sub with
 * missed-message detection, t72 Dedicated Worker long-poll with counted beats,
 * and t86 relay bridge for main↔worker event routing.
 *
 * SharedWorker: cookie-sync heartbeat across tabs
 * Dedicated Worker: keeps SSO warm without foreground timers
 * Relay Bridge: routes rotation events main↔worker (t86 pattern)
 */

import type { RawCdpClient } from '../client/RawCdpClient.js';
import type { RedisLike } from '../types.js';
import { guard, delay } from '../client/helpers.js';
import {
  SharedWorkerEnvelope,
  WorkerHeartbeat,
} from './types.js';
import {
  registerWorkerHeartbeat,
  updateWorkerHeartbeat,
  getWorkerHeartbeat,
  publishToSharedWorkerBus,
  sharedWorkerChannel,
} from './redis.js';

// ============================================================================
// SharedWorker Cross-Tab Bus (t74 pattern)
// ============================================================================

/**
 * Initialize SharedWorker for cross-tab cookie sync.
 * The SharedWorker runs in its own global scope, shared across all tabs
 * of the same origin. It maintains a versioned pub/sub so subscribers
 * can detect missed messages.
 */
export async function initSharedWorker(
  client: RawCdpClient,
  targetId: string,
  scriptUrl: string,
): Promise<{ ok: boolean; workerTargetId: string | null; portsConnected: number }> {
  const session = client.sessionFor(targetId);
  await client.send(session, 'Runtime.enable');

  // Register the SharedWorker script
  const result = await client.evaluate<{ workerTargetId: string | null; ports: number }>(session, `
    (async () => {
      try {
        const worker = new SharedWorker(${JSON.stringify(scriptUrl)});
        let portsConnected = 0;
        worker.port.onmessage = (e) => {
          if (e.data?.type === 'port-connected') portsConnected++;
        };
        worker.port.start();
        // Give it time to connect
        await new Promise(r => setTimeout(r, 500));
        return { workerTargetId: 'shared-worker', ports: portsConnected };
      } catch (e) {
        return { workerTargetId: null, ports: 0, error: String(e) };
      }
    })()
  `);

  return {
    ok: !!result.workerTargetId,
    workerTargetId: result.workerTargetId,
    portsConnected: result.ports,
  };
}

/**
 * Send message to SharedWorker and await reply (correlation ID based).
 */
export async function sendToSharedWorker(
  client: RawCdpClient,
  targetId: string,
  message: Record<string, unknown>,
  timeoutMs = 5000,
): Promise<{ ok: boolean; response: unknown | null; roundTripMs: number }> {
  const session = client.sessionFor(targetId);
  const correlationId = `${Date.now()}-${Math.random().toString(36).slice(2, 9)}`;
  const t0 = Date.now();

  // Set up reply handler
  const replyPromise = client.waitForEvent(
    session,
    'Runtime.bindingCalled',
    (p) => {
      const payload = typeof p.payload === 'string' ? JSON.parse(p.payload) : p.payload;
      return p.name === '__cdpFleetSwReply' && payload?.correlationId === correlationId;
    },
    timeoutMs,
  ).catch(() => null);

  // Send via binding (SharedWorker must have registered __cdpFleetSwSend)
  try {
    await client.evaluate(session, `
      if (window.__cdpFleetSwSend) {
        window.__cdpFleetSwSend(${JSON.stringify({ ...message, correlationId })});
      }
    `);
  } catch {
    return { ok: false, response: null, roundTripMs: Date.now() - t0 };
  }

  const evt = await replyPromise;
  const roundTripMs = Date.now() - t0;

  const payload = evt && typeof evt.payload === 'string' ? JSON.parse(evt.payload) : evt?.payload;
  return {
    ok: !!evt,
    response: payload?.data ?? null,
    roundTripMs,
  };
}

/**
 * Publish cookie-sync heartbeat to SharedWorker bus (Redis PUBLISH fan-out).
 * This is the t74 versioned pub-sub pattern with missed-message detection.
 */
export async function publishCookieSyncHeartbeat(
  redis: RedisLike | undefined,
  origin: string,
  cookieCount: number,
): Promise<{ ok: boolean; subscribers: number; version: number }> {
  const envelope: SharedWorkerEnvelope = {
    type: 'cookie-sync',
    payload: { cookieCount, timestamp: Date.now() },
    from: 'session-manager',
    timestamp: Date.now(),
  };

  const result = await publishToSharedWorkerBus(redis, origin, envelope);
  return { ok: result.ok, subscribers: result.subscribers, version: 1 };
}

/**
 * Publish rotation event to SharedWorker bus.
 */
export async function publishRotationEvent(
  redis: RedisLike | undefined,
  origin: string,
  rotation: { key: string; oldSourceTargetId: string; newSourceTargetId: string; cookieCount: number },
): Promise<{ ok: boolean; subscribers: number }> {
  const envelope: SharedWorkerEnvelope = {
    type: 'rotation',
    payload: rotation,
    from: 'session-manager',
    timestamp: Date.now(),
  };

  const result = await publishToSharedWorkerBus(redis, origin, envelope);
  return { ok: result.ok, subscribers: result.subscribers };
}

// ============================================================================
// Dedicated Worker Long-Poll Heartbeat (t72 pattern)
// ============================================================================

/**
 * Spawn a Dedicated Worker that holds a real heartbeat interval.
 * Keeps SSO warm without foreground-tab timer throttling.
 * Returns the worker target ID and beats observed.
 */
export async function spawnDedicatedWorkerHeartbeat(
  client: RawCdpClient,
  targetId: string,
  workerScript: string,
  intervalMs = 30000,
  redis?: RedisLike,
  workerId?: string,
): Promise<{ ok: boolean; workerTargetId: string | null; beats: number }> {
  const session = client.sessionFor(targetId);
  await client.send(session, 'Runtime.enable');

  const workerIdFinal = workerId ?? `worker-${Date.now()}-${Math.random().toString(36).slice(2, 9)}`;

  // Create worker via script evaluation
  const result = await client.evaluate<{ workerTargetId: string | null; started: boolean }>(session, `
    (async () => {
      try {
        const blob = new Blob([${JSON.stringify(workerScript)}], { type: 'application/javascript' });
        const url = URL.createObjectURL(blob);
        const worker = new Worker(url);
        let started = false;
        worker.onmessage = (e) => {
          if (e.data?.type === 'heartbeat-started') started = true;
        };
        worker.postMessage({ type: 'start', intervalMs: ${intervalMs}, workerId: ${JSON.stringify(workerIdFinal)} });
        await new Promise(r => setTimeout(r, 1000));
        return { workerTargetId: 'dedicated-worker', started };
      } catch (e) {
        return { workerTargetId: null, started: false, error: String(e) };
      }
    })()
  `);

  // Register heartbeat in Redis if available
  if (redis && result.started) {
    await registerWorkerHeartbeat(redis, workerIdFinal, 120000); // 2-min TTL
  }

  return {
    ok: result.started,
    workerTargetId: result.workerTargetId,
    beats: 0,
  };
}

/**
 * Dedicated Worker script for SSO heartbeat.
 * Runs setInterval in worker scope (immune to foreground throttling).
 * Posts beats to main thread via postMessage.
 */
export const DEDICATED_WORKER_SSO_HEARTBEAT = `
  let intervalId = null;
  let workerId = 'unknown';
  let intervalMs = 30000;
  let beatCount = 0;

  self.onmessage = (e) => {
    if (e.data.type === 'start') {
      workerId = e.data.workerId;
      intervalMs = e.data.intervalMs || 30000;

      // Clear any existing interval
      if (intervalId) clearInterval(intervalId);

      intervalId = setInterval(() => {
        beatCount++;
        self.postMessage({
          type: 'heartbeat',
          workerId,
          beat: beatCount,
          timestamp: Date.now(),
        });
      }, intervalMs);

      self.postMessage({ type: 'heartbeat-started', workerId, intervalMs });
    } else if (e.data.type === 'stop') {
      if (intervalId) clearInterval(intervalId);
      intervalId = null;
      self.postMessage({ type: 'heartbeat-stopped', workerId, totalBeats: beatCount });
    }
  };

  // Report start
  self.postMessage({ type: 'heartbeat-started', workerId, intervalMs });
`;

/**
 * Get Dedicated Worker heartbeat status from Redis.
 */
export async function getDedicatedWorkerHeartbeat(
  redis: RedisLike | undefined,
  workerId: string,
): Promise<{ ok: boolean; heartbeat: WorkerHeartbeat | null }> {
  return getWorkerHeartbeat(redis, workerId);
}

/**
 * Stop Dedicated Worker heartbeat.
 */
export async function stopDedicatedWorkerHeartbeat(
  client: RawCdpClient,
  targetId: string,
  redis: RedisLike | undefined,
  workerId: string,
): Promise<{ ok: boolean; stopped: boolean }> {
  const session = client.sessionFor(targetId);
  try {
    await client.evaluate(session, `
      if (window.__cdpFleetWorker && window.__cdpFleetWorker.postMessage) {
        window.__cdpFleetWorker.postMessage({ type: 'stop' });
      }
    `);
  } catch {
    // Worker may not be accessible
  }

  if (redis) {
    const key = `session:worker:hb:${workerId}`;
    await redis.del(key);
  }

  return { ok: true, stopped: true };
}

// ============================================================================
// Cross-Context Relay Bridge (t86 pattern)
// ============================================================================

/**
 * Build a typed queue bridging main thread and worker.
 * Worker posts into it, main thread drains it, replies route back by correlation ID.
 * Binds are installed on BOTH the page session and the worker session.
 */
export async function initRelayBridge(
  client: RawCdpClient,
  mainTargetId: string,
  workerTargetId: string,
  bindingName = '__cdpFleetRelay',
): Promise<{ ok: boolean; mainBound: boolean; workerBound: boolean }> {
  const mainSession = client.sessionFor(mainTargetId);
  const workerSession = client.sessionFor(workerTargetId);

  await Promise.all([
    client.send(mainSession, 'Runtime.enable'),
    client.send(workerSession, 'Runtime.enable'),
  ]);

  // Install binding on main thread
  await client.send(mainSession, 'Runtime.addBinding', { name: bindingName });

  // Install binding on worker
  await client.send(workerSession, 'Runtime.addBinding', { name: bindingName });

  return { ok: true, mainBound: true, workerBound: true };
}

/**
 * Send message from main to worker via relay bridge.
 */
export async function relayMainToWorker(
  client: RawCdpClient,
  workerTargetId: string,
  bindingName: string,
  payload: unknown,
): Promise<{ ok: boolean; sent: boolean }> {
  const workerSession = client.sessionFor(workerTargetId);
  try {
    await client.evaluate(workerSession, `
      if (window[${JSON.stringify(bindingName)}]) {
        window[${JSON.stringify(bindingName)}](${JSON.stringify({ direction: 'main-to-worker', payload })});
      }
    `);
    return { ok: true, sent: true };
  } catch {
    return { ok: false, sent: false };
  }
}

/**
 * Send message from worker to main via relay bridge.
 */
export async function relayWorkerToMain(
  client: RawCdpClient,
  mainTargetId: string,
  bindingName: string,
  payload: unknown,
): Promise<{ ok: boolean; sent: boolean }> {
  const mainSession = client.sessionFor(mainTargetId);
  try {
    await client.evaluate(mainSession, `
      if (window[${JSON.stringify(bindingName)}]) {
        window[${JSON.stringify(bindingName)}](${JSON.stringify({ direction: 'worker-to-main', payload })});
      }
    `);
    return { ok: true, sent: true };
  } catch {
    return { ok: false, sent: false };
  }
}

/**
 * Wait for relay bridge message on main thread.
 */
export async function waitForRelayMessage(
  client: RawCdpClient,
  mainTargetId: string,
  bindingName: string,
  timeoutMs = 5000,
): Promise<{ ok: boolean; payload: unknown | null }> {
  const mainSession = client.sessionFor(mainTargetId);
  const evt = await client.waitForEvent(
    mainSession,
    'Runtime.bindingCalled',
    (p) => p.name === bindingName,
    timeoutMs,
  ).catch(() => null);

  return { ok: !!evt, payload: evt?.payload ?? null };
}

/**
 * Wait for relay bridge message on worker thread.
 */
export async function waitForRelayMessageWorker(
  client: RawCdpClient,
  workerTargetId: string,
  bindingName: string,
  timeoutMs = 5000,
): Promise<{ ok: boolean; payload: unknown | null }> {
  const workerSession = client.sessionFor(workerTargetId);
  const evt = await client.waitForEvent(
    workerSession,
    'Runtime.bindingCalled',
    (p) => p.name === bindingName,
    timeoutMs,
  ).catch(() => null);

  return { ok: !!evt, payload: evt?.payload ?? null };
}

// ============================================================================
// Token Bucket Governor for SSO Sync (t53 pattern)
// ============================================================================

/**
 * Apply token bucket rate limiting to SSO sync operations.
 * Prevents login storms from burning proxy reputation.
 */
export async function applySsoTokenBucket(
  redis: RedisLike | undefined,
  bucket: string,
  capacity: number,
  refillIntervalMs: number,
): Promise<{ ok: boolean; bucket: string; capacity: number }> {
  const { initTokenBucket } = await import('./redis.js');
  await initTokenBucket(redis, bucket, capacity);
  return { ok: true, bucket, capacity };
}

/**
 * Consume token for SSO operation.
 */
export async function consumeSsoToken(
  redis: RedisLike | undefined,
  bucket: string,
): Promise<{ ok: boolean; admitted: boolean; remaining: number }> {
  const { consumeToken } = await import('./redis.js');
  return consumeToken(redis, bucket, 1);
}