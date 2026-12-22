/**
 * Session & Profile Manager — main module.
 *
 * Implements the session and profile manager borrowed with attribution from
 * playwright-mcp profiles (persistent per-workspace, isolated memory-only,
 * storage-state import, init-page and init-script hooks, extension mode,
 * idle-timeout, shared context), adapted to raw CDP plus the existing SSO relay:
 * src/session/ with persistent profiles/{workspaceHash}/, ephemeral isolated
 * contexts, storage-state in and out, init-page.ts and init-script.js via the
 * t21 addScriptToEvaluateOnNewDocument hook path, extension-mode read-only
 * observer preset of tools t03, t05, t11, t12, t30 through t35, t39, t70,
 * leaseTarget with TTL plus idle reaper plus shared-context flag semantics,
 * with zero Playwright dependency.
 */

// Types
export * from './types.js';

// Session Manager Facade
import type { RawCdpClient } from '../client/RawCdpClient.js';
import type { RedisLike } from '../types.js';
import type { ListenerScope } from '../client/RawCdpClient.js';
import type {
  SessionConfig,
  ProfileResult,
  LeaseResult,
  SsoResult,
  ObserverResult,
  PersistentProfile,
  EphemeralProfile,
  TargetLease,
  SharedContextConfig,
} from './types.js';
import {
  consultSkillRegistry,
  compileSkillSuggestions,
  createSkillRegistry,
  type SkillRegistry,
  type SkillLookupResult,
  type SkillRegistryEntry,
} from '../skill-registry/index.js';
import {
  computeWorkspaceHash,
  createPersistentProfile,
  loadPersistentProfile,
  createEphemeralProfile,
  cleanupEphemeralProfile,
  exportProfileToSso,
  adoptSsoIntoProfile,
  attachExtensionMode,
} from './profiles.js';
import {
  leaseTarget,
  createAndLeaseTarget,
  releaseTargetLease,
  getTargetLeaseStatus,
  extendTargetLease,
  startLeaseWatchdog,
  startIdleReaper,
  initSharedContext,
} from './leases.js';
import {
  exportSso,
  exportSsoForWorkspace,
  adoptSso,
  adoptSsoForWorkspace,
  rotateSso,
  checkSsoPacket,
} from './sso.js';
import {
  spawnDedicatedWorkerHeartbeat,
  DEDICATED_WORKER_SSO_HEARTBEAT,
  initRelayBridge,
  waitForRelayMessage,
  waitForRelayMessageWorker,
} from './worker.js';
import {
  attachObserver,
  executeObserverTool,
  detachObserver,
  recordObserverSession,
} from './observer.js';

/**
 * SessionManager — unified facade for session, profile, lease, SSO, worker, and observer operations.
 */
export class SessionManager {
  private client: RawCdpClient;
  private redis: RedisLike | null;
  private config: SessionConfig;
  private scope: ListenerScope | null = null;

  constructor(client: RawCdpClient, redis: RedisLike | null, config: SessionConfig) {
    this.client = client;
    this.redis = redis;
    this.config = config;
  }

  /** Set the listener scope for the current operation. */
  setScope(scope: ListenerScope): void {
    this.scope = scope;
  }

  // ---------------------------------------------------------------------------
  // Profile Operations
  // ---------------------------------------------------------------------------

  /** Create or load persistent profile for this workspace. */
  async ensurePersistentProfile(): Promise<ProfileResult> {
    const workspaceHash = computeWorkspaceHash(this.config.workspaceId);
    const existing = this.redis ? await this.getProfileFromRedis(workspaceHash.hash) : null;

    if (existing && 'storageStatePath' in existing) {
      return loadPersistentProfile(this.client, this.redis ?? undefined, this.config, this.scope ?? undefined);
    }

    return createPersistentProfile(this.client, this.redis ?? undefined, this.config, this.scope ?? undefined);
  }

  /** Create ephemeral (isolated) profile for this workspace. */
  async createEphemeral(): Promise<ProfileResult> {
    return createEphemeralProfile(this.client, this.redis ?? undefined, this.config, this.scope ?? undefined);
  }

  /** Clean up ephemeral profile. */
  async cleanupEphemeral(): Promise<{ ok: boolean }> {
    return cleanupEphemeralProfile(this.client, this.redis ?? undefined, this.config);
  }

  /** Export current profile to SSO packet. */
  async exportToSso(): Promise<SsoResult & { cookieCount: number }> {
    const session = this.client.sessionFor(await this.client.defaultTarget());
    return exportProfileToSso(this.client, session, this.redis ?? undefined, this.config);
  }

  /** Adopt SSO packet into current profile. */
  async adoptSsoIntoProfile(): Promise<SsoResult> {
    const session = this.client.sessionFor(await this.client.defaultTarget());
    return adoptSsoIntoProfile(this.client, session, this.redis ?? undefined, this.config);
  }

  private async getProfileFromRedis(workspaceHash: string): Promise<PersistentProfile | EphemeralProfile | null> {
    if (!this.redis) return null;
    const { getProfile } = await import('./redis.js');
    return getProfile(this.redis ?? undefined, workspaceHash);
  }

  // ---------------------------------------------------------------------------
  // Lease Operations
  // ---------------------------------------------------------------------------

  /** Acquire lease on a target (create if needed). */
  async acquireLease(targetId?: string, owner?: string): Promise<LeaseResult & { targetId: string }> {
    const effectiveOwner = owner ?? this.config.workspaceId;
    const ttlMs = this.config.leaseTtlMs;

    if (targetId) {
      const result = await leaseTarget(this.client, this.redis ?? undefined, targetId, effectiveOwner, ttlMs);
      return { ...result, targetId };
    }

    return createAndLeaseTarget(this.client, this.redis ?? undefined, effectiveOwner, ttlMs);
  }

  /** Release lease on a target. */
  async releaseLease(targetId: string, owner?: string): Promise<LeaseResult> {
    const effectiveOwner = owner ?? this.config.workspaceId;
    return releaseTargetLease(this.client, this.redis ?? undefined, targetId, effectiveOwner);
  }

  /** Get lease status. */
  async getLeaseStatus(targetId: string): Promise<LeaseResult> {
    return getTargetLeaseStatus(this.redis ?? undefined, targetId);
  }

  /** Extend lease TTL. */
  async extendLease(targetId: string, owner?: string, additionalMs?: number): Promise<LeaseResult> {
    const effectiveOwner = owner ?? this.config.workspaceId;
    return extendTargetLease(this.redis ?? undefined, targetId, effectiveOwner, additionalMs ?? this.config.leaseTtlMs);
  }

  /** Start watchdog for leased target. */
  startWatchdog(targetId: string): { stop: () => void; fired: () => boolean } {
    return startLeaseWatchdog(this.client, targetId, this.config.leaseTtlMs);
  }

  /** Start idle reaper for leased target. */
  startIdleReaper(targetId: string, owner?: string): { stop: () => void; lastActivity: () => number } {
    const effectiveOwner = owner ?? this.config.workspaceId;
    const session = this.client.sessionFor(targetId);
    return startIdleReaper(this.client, session, this.redis ?? undefined, targetId, effectiveOwner, this.config.idleTimeoutMs);
  }

  /** Initialize shared context for leased target. */
  async initSharedContext(participants: string[]): Promise<{ ok: boolean; coordinator: string; participants: string[] }> {
    const targetId = await this.client.defaultTarget();
    return initSharedContext(this.client, this.redis ?? undefined, targetId, {
      enabled: this.config.sharedContext,
      coordinatorId: this.config.workspaceId,
      participantIds: participants,
    });
  }

  // ---------------------------------------------------------------------------
  // SSO Operations
  // ---------------------------------------------------------------------------

  /** Export SSO for this workspace. */
  async exportSsoForWorkspace(): Promise<SsoResult & { key: string }> {
    return exportSsoForWorkspace(this.client, await this.client.defaultTarget(), this.redis ?? undefined, this.config.workspaceId, this.config.ssoTtlSeconds, this.config.ssoIncludeValues);
  }

  /** Adopt SSO for this workspace. */
  async adoptSsoForWorkspace(): Promise<SsoResult & { key: string }> {
    return adoptSsoForWorkspace(this.client, await this.client.defaultTarget(), this.redis ?? undefined, this.config.workspaceId);
  }

  /** Rotate SSO to new target. */
  async rotateSso(newTargetId: string): Promise<SsoResult & { rotated: boolean }> {
    const oldTargetId = await this.client.defaultTarget();
    const { createHash } = await import('node:crypto');
    const key = `workspace:${createHash('sha256').update(this.config.workspaceId).digest('hex').slice(0, 16)}`;
    return rotateSso(this.client, oldTargetId, newTargetId, this.redis ?? undefined, key, this.config.ssoTtlSeconds, this.config.ssoIncludeValues);
  }

  /** Check SSO packet status. */
  async checkSso(): Promise<{ ok: boolean; exists: boolean; ttlSeconds: number | null; cookieCount: number | null }> {
    const { createHash } = await import('node:crypto');
    const key = `workspace:${createHash('sha256').update(this.config.workspaceId).digest('hex').slice(0, 16)}`;
    return checkSsoPacket(this.redis ?? undefined, key);
  }

  // ---------------------------------------------------------------------------
  // Worker Operations
  // ---------------------------------------------------------------------------

  /** Spawn dedicated worker for SSO heartbeat. */
  async spawnSsoHeartbeatWorker(workerId?: string): Promise<{ ok: boolean; workerTargetId: string | null; beats: number }> {
    const targetId = await this.client.defaultTarget();
    return spawnDedicatedWorkerHeartbeat(this.client, targetId, DEDICATED_WORKER_SSO_HEARTBEAT, 30000, this.redis ?? undefined, workerId);
  }

  /** Initialize relay bridge between main and worker. */
  async initRelayBridge(workerTargetId: string): Promise<{ ok: boolean; mainBound: boolean; workerBound: boolean }> {
    const mainTargetId = await this.client.defaultTarget();
    return initRelayBridge(this.client, mainTargetId, workerTargetId);
  }

  /** Wait for relay message from worker. */
  async waitForRelayMessage(bindingName: string, timeoutMs?: number): Promise<{ ok: boolean; payload: unknown | null }> {
    const mainTargetId = await this.client.defaultTarget();
    return waitForRelayMessage(this.client, mainTargetId, bindingName, timeoutMs);
  }

  /** Wait for relay message on worker. */
  async waitForRelayMessageWorker(workerTargetId: string, bindingName: string, timeoutMs?: number): Promise<{ ok: boolean; payload: unknown | null }> {
    return waitForRelayMessageWorker(this.client, workerTargetId, bindingName, timeoutMs);
  }

  // ---------------------------------------------------------------------------
  // Observer Operations
  // ---------------------------------------------------------------------------

  /** Attach observer to operator's tab. */
  async attachObserver(targetId: string): Promise<ObserverResult> {
    return attachObserver(this.client, targetId);
  }

  /** Execute observer tool. */
  async executeObserverTool(toolName: string, args: Record<string, unknown>): Promise<{ ok: boolean; result: unknown; tool: string }> {
    const targetId = await this.client.defaultTarget();
    return executeObserverTool(this.client, targetId, toolName, args, this.redis ?? undefined);
  }

  /** Detach observer. */
  async detachObserver(targetId: string): Promise<{ ok: boolean; detached: boolean }> {
    return detachObserver(this.client, targetId);
  }

  /** Record observer session for canary. */
  async recordObserverSession(toolsExecuted: string[], startTime: number): Promise<{ ok: boolean; recordId: string | null }> {
    return recordObserverSession(this.redis ?? undefined, await this.client.defaultTarget(), toolsExecuted, startTime);
  }

  // ---------------------------------------------------------------------------
  // Skill Registry Operations (Phase _06)
  // ---------------------------------------------------------------------------

  /** Create a SkillRegistry instance for session operations. */
  createSkillRegistry(): SkillRegistry {
    return createSkillRegistry(this.redis);
  }

  /** Consult skill registry before inventing an approach for session operations. */
  async consultSkills(origin: string, role?: string): Promise<SkillLookupResult> {
    const session = this.client.sessionFor(await this.client.defaultTarget());
    return consultSkillRegistry(this.client, session, this.redis, origin, role);
  }

  /** Compile skill suggestions for session operations. */
  async compileSkillSuggestions(origin: string, role?: string, maxResults = 10): Promise<readonly SkillRegistryEntry[]> {
    return compileSkillSuggestions(this.redis, origin, role, maxResults);
  }

  /** Get skill suggestions for a specific session operation. */
  async getSkillSuggestions(origin: string, targetRole: string): Promise<readonly SkillRegistryEntry[]> {
    const session = this.client.sessionFor(await this.client.defaultTarget());
    const result = await consultSkillRegistry(this.client, session, this.redis, origin, targetRole);
    return result.suggestions;
  }

  /** Get skill registry statistics. */
  async getSkillRegistryStats(): Promise<{
    ok: boolean;
    totalSkills: number;
    totalProposals: number;
    totalEvents: number;
    activeLeases: number;
  }> {
    const registry = createSkillRegistry(this.redis);
    return registry.getStats();
  }
}

/**
 * Create a SessionManager with the given configuration.
 */
export function createSessionManager(
  client: RawCdpClient,
  redis: RedisLike | null,
  config: Partial<SessionConfig> & { workspaceId: string },
): SessionManager {
  const { workspaceId, ...restConfig } = config;
  const defaultConfig: SessionConfig = {
    workspaceId,
    profileContext: 'persistent',
    sharedContext: false,
    idleTimeoutMs: 300000, // 5 minutes
    leaseTtlMs: 30000, // 30 seconds
    ssoKey: `workspace:${require('node:crypto').createHash('sha256').update(workspaceId).digest('hex').slice(0, 16)}`,
    ssoTtlSeconds: 900, // 15 minutes
    ssoIncludeValues: true,
    extensionMode: false,
    ...restConfig,
  };

  return new SessionManager(client, redis, defaultConfig);
}

/**
 * Default session configuration for a workspace.
 */
export function defaultSessionConfig(workspaceId: string): SessionConfig {
  const { createHash } = require('node:crypto');
  return {
    workspaceId,
    profileContext: 'persistent',
    sharedContext: false,
    idleTimeoutMs: 300000,
    leaseTtlMs: 30000,
    ssoKey: `workspace:${createHash('sha256').update(workspaceId).digest('hex').slice(0, 16)}`,
    ssoTtlSeconds: 900,
    ssoIncludeValues: true,
    extensionMode: false,
  };
}

// Re-export individual module functions for direct access
export * from './profiles.js';
export * from './leases.js';
export * from './sso.js';
export * from './worker.js';
export * from './observer.js';
// Note: redis.js functions are re-exported via the other modules
// Note: types.js exports SharedContextConfig and other types - re-export explicitly to avoid ambiguity
export type { SharedContextConfig } from './types.js';

// ============================================================================
// Skill Registry Integration (Phase _06)
// ============================================================================

/**
 * Create a SkillRegistry instance for session operations.
 * Single-layer rule: uses src/snapshot + src/session only, no second CDP impl.
 */
export function createSessionSkillRegistry(redis: RedisLike | null): SkillRegistry {
  return createSkillRegistry(redis);
}

/**
 * Consult skill registry before inventing an approach for session operations.
 * Implements "goto consults registry" — one discovery becomes the fleet fix.
 */
export async function consultSessionSkills(
  client: RawCdpClient,
  session: import('puppeteer-core').CDPSession,
  redis: RedisLike | null,
  origin: string,
  role?: string,
): Promise<SkillLookupResult> {
  return consultSkillRegistry(client, session, redis, origin, role);
}

/**
 * Compile skill suggestions for session operations.
 * Runs in worker (t84 pattern) to avoid main-thread walk.
 */
export async function compileSessionSkillSuggestions(
  redis: RedisLike | null,
  origin: string,
  role?: string,
  maxResults = 10,
): Promise<SkillRegistryEntry[]> {
  return compileSkillSuggestions(redis, origin, role, maxResults);
}