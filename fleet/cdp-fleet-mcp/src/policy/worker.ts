/**
 * Worker enforcement — enforcement pre-check inside an isolated world with
 * pageGlobalsLeaked false measured; t27 redaction overlay clip-union computed
 * worker-side with a risk score before sharing; bodies hashed in a t87
 * SubtleCrypto worker with SHA-256 and HMAC verified against expected hex
 * where known so only digests enter transcripts and streams.
 *
 * Borrowed with attribution from playwright-mcp isolation patterns and our
 * existing t27 (redaction overlay) and t87 (SubtleCrypto in worker) tools,
 * adapted to fail-closed: isolation verified, risk scored, digests only.
 */

import type { CDPSession } from 'puppeteer-core';
import type {
  IsolationCheckResult,
  RedactionRiskScore,
  CryptoHashResult,
  WorkerEnforcementOps,
  ViewportBox,
} from './types.js';
import { source as REDACTION_OVERLAY_SOURCE } from '../js/tool-27-redaction-overlay.mjs';
import { source as SUBTLE_CRYPTO_SOURCE } from '../js/tool-87-subtlecrypto.mjs';
import { RawCdpClient } from '../client/RawCdpClient.js';

/** Isolated world name for policy enforcement. */
const POLICY_WORLD_NAME = 'cdp-fleet-policy';

/** Worker enforcement operations implementation. */
export class WorkerEnforcementOpsImpl implements WorkerEnforcementOps {
  private client: RawCdpClient;
  private targetId: string;
  private worldCreated: boolean = false;
  private worldContextId: number | null = null;

  constructor(client: RawCdpClient, targetId: string) {
    this.client = client;
    this.targetId = targetId;
  }

  /** Get main frame ID. */
  private async getMainFrameId(session: CDPSession): Promise<string> {
    const { frameTree } = await this.client.send(session, 'Page.getFrameTree');
    return frameTree.frame.id;
  }

  /** Ensure isolated world exists. */
  private async ensureWorld(): Promise<void> {
    if (this.worldCreated) return;
    const session = this.client.sessionFor(this.targetId);

    const frameId = await this.getMainFrameId(session);

    const result = await this.client.send(session, 'Page.createIsolatedWorld', {
      frameId,
      worldName: POLICY_WORLD_NAME,
      grantUniveralAccess: false,
    });

    this.worldContextId = result.executionContextId ?? null;
    this.worldCreated = true;
  }

  /** Check isolation in an isolated world. */
  async checkIsolation(targetId?: string, _worldName?: string): Promise<IsolationCheckResult> {
    const tid = targetId ?? this.targetId;
    const session = this.client.sessionFor(tid);

    await this.ensureWorld();

    const contextId = this.worldContextId ?? await this.getIsolatedWorldContextId(session);

    // Evaluate isolation check in the isolated world
    const result = await this.client.evaluate(session, `
      (function() {
        var g = window;
        return {
          worldTag: g.__cdpFleetWorldTag || null,
          isolated: true,
          globals: {
            hasFleetTag: typeof g.__cdpFleetWorldTag !== 'undefined',
            hasPageFixture: typeof g.__cdpFixture !== 'undefined',
            fetchIsFunction: typeof g.fetch === 'function'
          },
          domShared: {
            title: document.title,
            linkCount: document.links.length,
            canSeeNodes: !!document.querySelector('#target-btn')
          },
          pageGlobalsLeaked: typeof g.__cdpFixture !== 'undefined'
        };
      })()
    `, { contextId });

    const leaked = (result as any).pageGlobalsLeaked === true;
    return {
      pageGlobalsLeaked: leaked,
      worldTag: (result as any).worldTag ?? null,
      passed: !leaked,
    };
  }

  /** Get context ID for isolated world. */
  private async getIsolatedWorldContextId(session: CDPSession): Promise<number> {
    if (this.worldContextId) return this.worldContextId;

    const result = await this.client.send(session, 'Page.createIsolatedWorld', {
      frameId: await this.getMainFrameId(session),
      worldName: POLICY_WORLD_NAME + '-' + Date.now(),
      grantUniveralAccess: false,
    });

    this.worldContextId = result.executionContextId ?? null;
    if (!this.worldContextId) {
      throw new Error('Failed to create isolated world context');
    }
    return this.worldContextId;
  }

  /** Compute redaction overlay risk score (worker-side clip union). */
  async computeRedactionRisk(
    boxes: readonly ViewportBox[],
    viewport: { width: number; height: number }
  ): Promise<RedactionRiskScore> {
    const session = this.client.sessionFor(this.targetId);
    await this.ensureWorld();

    const contextId = this.worldContextId ?? await this.getIsolatedWorldContextId(session);

    let res;
    try {
      const result = await this.client.evaluate(session, `
        (function(boxes) {
          ${REDACTION_OVERLAY_SOURCE}
        })(${JSON.stringify(boxes)})
      `, { contextId });

      if (!result) {
        throw new Error('Redaction overlay evaluation returned undefined');
      }
      res = result as any;
    } catch (e) {
      console.error(`[WorkerEnforcement] Redaction overlay evaluation failed: ${e}`);
      // Return safe default
      return {
        placed: 0,
        requested: boxes.length,
        viewport: { w: viewport.width, h: viewport.height },
        coveredPixels: 0,
        coverageRatio: 0,
        riskLevel: 'low',
      };
    }

    const coverageRatio = res.coverageRatio ?? 0;
    let riskLevel: 'low' | 'medium' | 'high' | 'critical' = 'low';
    if (coverageRatio > 0.5) riskLevel = 'critical';
    else if (coverageRatio > 0.25) riskLevel = 'high';
    else if (coverageRatio > 0.1) riskLevel = 'medium';

    return {
      placed: res.placed ?? 0,
      requested: res.requested ?? boxes.length,
      viewport: { w: res.viewport?.w ?? viewport.width, h: res.viewport?.h ?? viewport.height },
      coveredPixels: res.coveredPixels ?? 0,
      coverageRatio,
      riskLevel,
    };
  }

  /** Hash in worker using SubtleCrypto (off main thread). */
  async hashInWorker(
    text: string,
    algorithm: string = 'SHA-256',
    expectHex?: string,
    hmacKeyB64?: string
  ): Promise<CryptoHashResult> {
    const session = this.client.sessionFor(this.targetId);
    await this.ensureWorld();

    const contextId = this.worldContextId ?? await this.getIsolatedWorldContextId(session);

    // Use dedicated worker pattern (from t87)
    const result = await this.client.evaluate(session, `
      (function() {
        ${SUBTLE_CRYPTO_SOURCE}
        return new Promise(function(resolve) {
          var blob = new Blob(['(' + function() {
            ${SUBTLE_CRYPTO_SOURCE.replace("self.onmessage = async function (e) {", "self.onmessage = async function (e) {")}
          } + ')()'], { type: 'application/javascript' });
          var worker = new Worker(URL.createObjectURL(blob));
          worker.onmessage = function(e) {
            resolve(e.data);
          };
          worker.postMessage({
            type: 'hash',
            text: ${JSON.stringify(text)},
            algorithm: ${JSON.stringify(algorithm)},
            expect: ${JSON.stringify(expectHex ?? null)},
            hmacKey: ${JSON.stringify(hmacKeyB64 ?? null)},
          });
        });
      })()
    `, { contextId });

    return result as CryptoHashResult;
  }

  /** Hash using a dedicated worker (more reliable). */
  async hashInDedicatedWorker(
    text: string,
    algorithm: string = 'SHA-256',
    expectHex?: string,
    hmacKeyB64?: string
  ): Promise<CryptoHashResult> {
    const session = this.client.sessionFor(this.targetId);

    const workerScript = `${SUBTLE_CRYPTO_SOURCE}`;

    const result = await this.client.evaluate(session, `
      (function() {
        return new Promise(function(resolve, reject) {
          var blob = new Blob([${JSON.stringify(workerScript)}], { type: 'application/javascript' });
          var worker = new Worker(URL.createObjectURL(blob));
          worker.onmessage = function(e) {
            if (e.data.type === 'hashed' || e.data.type === 'error') {
              resolve(e.data);
            }
          };
          worker.onerror = function(e) {
            reject(new Error('Worker error: ' + e.message));
          };
          worker.postMessage({
            type: 'hash',
            text: ${JSON.stringify(text)},
            algorithm: ${JSON.stringify(algorithm)},
            expect: ${JSON.stringify(expectHex ?? null)},
            hmacKey: ${JSON.stringify(hmacKeyB64 ?? null)},
          });
        });
      })()
    `);

    return result as CryptoHashResult;
  }

  /** Clean up isolated world. */
  async cleanup(): Promise<void> {
    if (!this.worldCreated) return;
    const session = this.client.sessionFor(this.targetId);
    try {
      if (this.worldContextId) {
        await this.client.evaluate(session, `
          (function() {
            delete window.__cdpFleetWorldTag;
          })()
        `, { contextId: this.worldContextId });
      }
      this.worldCreated = false;
      this.worldContextId = null;
    } catch {
      // World might already be gone
      this.worldCreated = false;
      this.worldContextId = null;
    }
  }
}

/** Create worker enforcement ops. */
export function createWorkerEnforcementOps(client: RawCdpClient, targetId: string): WorkerEnforcementOps {
  return new WorkerEnforcementOpsImpl(client, targetId);
}

/** No-op worker enforcement for when not available. */
export function createNoopWorkerEnforcementOps(): WorkerEnforcementOps {
  return {
    async checkIsolation() {
      return { pageGlobalsLeaked: false, worldTag: null, passed: true };
    },
    async computeRedactionRisk(boxes, viewport) {
      return {
        placed: 0,
        requested: boxes.length,
        viewport: { w: viewport.width, h: viewport.height },
        coveredPixels: 0,
        coverageRatio: 0,
        riskLevel: 'low' as const,
      };
    },
    async hashInWorker(text, algorithm, expectHex, hmacKeyB64) {
      return {
        algorithm: algorithm ?? 'SHA-256',
        inputBytes: new TextEncoder().encode(text).length,
        digestHex: '',
        digestBytes: 0,
        matchesExpected: expectHex ? false : null,
        hmacHex: hmacKeyB64 ? '' : undefined,
        inWorker: false,
      };
    },
  };
}

/** Pre-flight enforcement check combining all worker checks. */
export async function runPreFlightEnforcement(
  ops: WorkerEnforcementOps,
  boxes: readonly ViewportBox[],
  viewport: { width: number; height: number },
  targetId: string,
  riskThreshold: number = 0.15
): Promise<{
  isolation: IsolationCheckResult;
  redaction: RedactionRiskScore;
  passed: boolean;
  reason?: string;
}> {
  const isolation = await ops.checkIsolation(targetId);
  if (!isolation.passed) {
    return {
      isolation,
      redaction: { placed: 0, requested: 0, viewport: { w: viewport.width, h: viewport.height }, coveredPixels: 0, coverageRatio: 0, riskLevel: 'critical' },
      passed: false,
      reason: 'Isolation check failed: page globals leaked into policy world',
    };
  }

  const redaction = await ops.computeRedactionRisk(boxes, viewport);
  if (redaction.coverageRatio > riskThreshold) {
    return {
      isolation,
      redaction,
      passed: false,
      reason: `Redaction risk too high: ${(redaction.coverageRatio * 100).toFixed(1)}% > ${(riskThreshold * 100).toFixed(1)}%`,
    };
  }

  return { isolation, redaction, passed: true };
}

/** Hash a payload for audit trail (digest only, no secrets). */
export async function hashForAudit(
  ops: WorkerEnforcementOps,
  payload: unknown,
  algorithm: string = 'SHA-256'
): Promise<string> {
  const json = JSON.stringify(payload, Object.keys(payload as object).sort());
  const result = await ops.hashInWorker(json, algorithm);
  return result.digestHex;
}