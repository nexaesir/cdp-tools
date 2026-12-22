/**
 * Policy evaluation engine — deny-by-default with per-origin allow/block,
 * per-capability enable, redirect re-check, token bucket, circuit breaker,
 * and per-program policy constraints.
 *
 * Borrowed with attribution from playwright-mcp caps/allowed-origins/blocked-origins,
 * adapted to fail-closed: blocklist evaluated before allowlist with redirects re-checked.
 *
 * Extended with mission policy: per-program policy enforcement constraints (program_name,
 * scope_decision, tool whitelist, deny rules) consumed by the fleet policy engine before
 * any CDP capability is released to the agent.
 */

import { createHash } from 'node:crypto';
import { readFile, access, constants } from 'node:fs/promises';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import type {
  PolicyDocument,
  PolicyContext,
  PolicyResult,
  PolicyVerdict,
  DenialCode,
  CapabilityId,
  GlobalPolicy,
  OriginPolicy,
  PolicyAuditEntry,
  ViewportBox,
  PolicyEngine,
  PolicyRedisOps,
  ProgramPolicySummary,
  ScopeDecision,
} from './types.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const DEFAULT_POLICY_PATH = resolve(__dirname, '..', '..', 'policy.json');

/** Glob pattern matching (supports * and ?). */
function matchGlob(pattern: string, url: string): boolean {
  const regex = new RegExp(
    '^' + pattern
      .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
      .replace(/\*/g, '.*')
      .replace(/\?/g, '.') + '$',
    'i',
  );
  return regex.test(url);
}

/** Extract origin from URL. */
function extractOrigin(url: string): string {
  try {
    const u = new URL(url);
    return `${u.protocol}//${u.host}`;
  } catch {
    return url;
  }
}

/** Check if URL matches any pattern in list. */
function matchesAny(patterns: readonly string[], url: string): boolean {
  return patterns.some((p) => matchGlob(p, url));
}

/** Compute SHA-256 digest for audit. */
function computeDigest(data: unknown): string {
  const json = JSON.stringify(data, Object.keys(data as object).sort());
  return createHash('sha256').update(json).digest('hex').slice(0, 16);
}

/** Console level ordering: error < warning < info < debug. */
const CONSOLE_LEVELS: Record<string, number> = { error: 0, warning: 1, info: 2, debug: 3 };

export class PolicyEngineImpl implements PolicyEngine {
  private policy: PolicyDocument | null = null;
  private policyPath: string;
  private redisOps: PolicyRedisOps | null = null;
  private loaded = false;
  private programPolicy: ProgramPolicySummary | null = null;
  private programScopeDecision: ScopeDecision = 'defer';

  constructor(policyPath?: string, redisOps?: PolicyRedisOps) {
    this.policyPath = policyPath ?? DEFAULT_POLICY_PATH;
    this.redisOps = redisOps ?? null;
  }

  /** Load policy from JSON file. */
  async loadPolicy(path?: string): Promise<void> {
    const p = path ?? this.policyPath;
    try {
      await access(p, constants.R_OK);
    } catch {
      throw new Error(`Policy file not readable: ${p}`);
    }
    const raw = await readFile(p, 'utf8');
    this.policy = JSON.parse(raw) as PolicyDocument;
    this.validatePolicy(this.policy);
    this.loaded = true;
  }

  /** Validate policy structure. */
  private validatePolicy(policy: PolicyDocument): void {
    if (!policy.global || !policy.origins || !policy.capabilities) {
      throw new Error('Invalid policy: missing required sections');
    }
    if (policy.global.defaultAction !== 'deny' && policy.global.defaultAction !== 'allow') {
      throw new Error('Invalid defaultAction: must be "deny" or "allow"');
    }
    if (!CONSOLE_LEVELS[policy.global.consoleLevel]) {
      throw new Error(`Invalid consoleLevel: ${policy.global.consoleLevel}`);
    }
    if (policy.global.imageResponses !== 'allow' &&
        policy.global.imageResponses !== 'omit' &&
        policy.global.imageResponses !== 'only') {
      throw new Error(`Invalid imageResponses: ${policy.global.imageResponses}`);
    }
  }

  /** Get current policy document. */
  getPolicy(): PolicyDocument | null {
    return this.policy;
  }

  /** Set the active mission program policy and scope decision for the engine.
   * Called by the mission policy loader before tools are released to the agent.
   * The engine stores this and attaches it to every policy audit entry so the
   * active program constraints are always visible in the audit trail.
   */
  setProgramPolicy(programPolicy: ProgramPolicySummary | null, scopeDecision: ScopeDecision): void {
    this.programPolicy = programPolicy;
    this.programScopeDecision = scopeDecision;
  }

  /** Active mission program policy, or null when no policy is loaded. */
  getProgramPolicy(): ProgramPolicySummary | null {
    return this.programPolicy;
  }

  /** Active scope decision for the current target under the program policy. */
  getProgramScopeDecision(): ScopeDecision {
    return this.programScopeDecision;
  }

  /** Reload policy from disk. */
  async reload(): Promise<void> {
    this.loaded = false;
    await this.loadPolicy();
  }

  /** Evaluate a policy context and return verdict. */
  async evaluate(context: PolicyContext): Promise<PolicyResult> {
    if (!this.loaded || !this.policy) {
      await this.loadPolicy();
    }
    const policy = this.policy!;

    const origin = extractOrigin(context.origin);
    const redirectOrigin = context.redirectUrl ? extractOrigin(context.redirectUrl) : null;

    // 1. Blocklist evaluated FIRST (fail-closed)
    if (matchesAny(policy.blocklist, context.origin)) {
      return this.deny('ORIGIN_BLOCKED', `Origin blocked by blocklist: ${context.origin}`, origin);
    }
    if (redirectOrigin && matchesAny(policy.blocklist, context.redirectUrl!)) {
      return this.deny('REDIRECT_TO_BLOCKED', `Redirect target blocked: ${context.redirectUrl}`, origin, undefined, redirectOrigin);
    }

    // 2. Find matching origin policy (allowlist checked after blocklist)
    const matchedOrigin = this.findMatchingOrigin(policy, origin);
    if (!matchedOrigin) {
      // No explicit allow — deny by default
      return this.deny('ORIGIN_NOT_ALLOWED', `Origin not in allowlist: ${origin}`, origin);
    }

    // 3. Check redirect re-check if enabled
    if (redirectOrigin && matchedOrigin.redirectRecheck) {
      const redirectMatch = this.findMatchingOrigin(policy, redirectOrigin);
      if (!redirectMatch || redirectMatch.action === 'deny') {
        return this.deny('REDIRECT_TO_BLOCKED', `Redirect target not allowed: ${context.redirectUrl}`, origin, undefined, redirectOrigin);
      }
    }

    // 4. Check capability if specified
    if (context.capability) {
      const capAllowed = matchedOrigin.capabilities.includes(context.capability);
      if (!capAllowed) {
        return this.deny('CAPABILITY_DISABLED', `Capability ${context.capability} not allowed for origin ${origin}`, origin, context.capability);
      }
    }

    // 5. Token bucket check (per-origin)
    let tokenBucketRemaining: number | undefined;
    if (this.redisOps && matchedOrigin.tokenBucket) {
      const bucketResult = await this.redisOps.consumeTokenBucket(origin, 1);
      tokenBucketRemaining = bucketResult.remaining;
      if (!bucketResult.admitted) {
        return this.deny('TOKEN_BUCKET_EXHAUSTED', `Token bucket exhausted for origin ${origin}`, origin, context.capability, undefined, tokenBucketRemaining);
      }
    }

    // 6. Circuit breaker check
    let circuitBreakerState: PolicyResult['circuitBreakerState'] = 'closed';
    if (this.redisOps && policy.global.circuitBreaker.enabled) {
      const breakerState = await this.redisOps.getCircuitBreakerState(origin);
      if (breakerState) {
        circuitBreakerState = breakerState.state;
        if (breakerState.state === 'open') {
          return this.deny('CIRCUIT_BREAKER_OPEN', `Circuit breaker open for origin ${origin}`, origin, context.capability, undefined, tokenBucketRemaining, circuitBreakerState);
        }
      }
    }

    // 7. Console level filtering
    if (context.consoleLevel) {
      const configuredLevel = CONSOLE_LEVELS[policy.global.consoleLevel] ?? 0;
      const requestLevel = CONSOLE_LEVELS[context.consoleLevel] ?? 0;
      if (requestLevel > configuredLevel) {
        return this.deny('CONSOLE_LEVEL_FILTERED', `Console level ${context.consoleLevel} filtered (max: ${policy.global.consoleLevel})`, origin, context.capability, undefined, tokenBucketRemaining, circuitBreakerState);
      }
    }

    // All checks passed
    const result: PolicyResult = {
      verdict: 'allow',
      message: `Policy allow: ${context.toolName} for ${origin}`,
      matchedOrigin: origin,
      matchedCapability: context.capability,
      tokenBucketRemaining,
      circuitBreakerState,
    };

    // Audit the decision
    await this.auditDecision(context, result);

    return result;
  }

  /** Find matching origin policy (exact match first, then glob). */
  private findMatchingOrigin(policy: PolicyDocument, origin: string): OriginPolicy | null {
    // Exact match first
    if (policy.origins[origin]) {
      return policy.origins[origin];
    }
    // Glob match
    for (const [pattern, config] of Object.entries(policy.origins)) {
      if (matchGlob(pattern, origin)) {
        return config;
      }
    }
    return null;
  }

  /** Create denial result. */
  private deny(
    reason: DenialCode,
    message: string,
    origin: string,
    capability?: CapabilityId,
    redirectOrigin?: string,
    tokenBucketRemaining?: number,
    circuitBreakerState?: PolicyResult['circuitBreakerState'],
  ): PolicyResult {
    const result: PolicyResult = {
      verdict: 'deny',
      reason,
      message,
      matchedOrigin: origin,
      matchedCapability: capability,
      tokenBucketRemaining,
      circuitBreakerState,
    };
    // Audit denials too (fire and forget)
    this.auditDecision({ ...{} as PolicyContext, toolName: '', toolId: 0, origin }, result).catch(() => undefined);
    return result;
  }

  /** Append audit entry to Redis stream. */
  private async auditDecision(context: PolicyContext, result: PolicyResult): Promise<void> {
    if (!this.redisOps) return;

    const entry: PolicyAuditEntry = {
      timestamp: Date.now(),
      toolName: context.toolName,
      toolId: context.toolId,
      origin: context.origin,
      verdict: result.verdict,
      reason: result.reason,
      capability: context.capability,
      digest: computeDigest({ context, result }),
      metadata: {
        matchedOrigin: result.matchedOrigin,
        matchedCapability: result.matchedCapability,
        tokenBucketRemaining: result.tokenBucketRemaining,
        circuitBreakerState: result.circuitBreakerState,
        programPolicy: this.programPolicy,
        programScopeDecision: this.programScopeDecision,
      },
    };

    await this.redisOps.appendAuditEntry(entry);
  }
}

/** Create a policy engine with optional Redis operations. */
export function createPolicyEngine(policyPath?: string, redisOps?: PolicyRedisOps): PolicyEngine {
  return new PolicyEngineImpl(policyPath, redisOps);
}

/** Get default policy engine (no Redis). */
export function createDefaultPolicyEngine(policyPath?: string): PolicyEngine {
  return new PolicyEngineImpl(policyPath);
}

/** Capability to tool mapping helper. */
export function getToolsForCapability(policy: PolicyDocument, capability: CapabilityId): readonly string[] {
  return policy.capabilities[capability]?.tools ?? [];
}

/** Check if a tool requires a specific capability. */
export function toolRequiresCapability(policy: PolicyDocument, toolName: string): CapabilityId | null {
  for (const [cap, config] of Object.entries(policy.capabilities)) {
    if (config.tools.includes(toolName)) {
      return cap as CapabilityId;
    }
  }
  return null;
}

/** Get origin policy for a URL. */
export function getOriginPolicy(policy: PolicyDocument, url: string): OriginPolicy | null {
  const origin = extractOrigin(url);
  // Exact match
  if (policy.origins[origin]) return policy.origins[origin];
  // Glob match
  for (const [pattern, config] of Object.entries(policy.origins)) {
    if (matchGlob(pattern, origin)) return config;
  }
  return null;
}

/** Check if URL is blocked by blocklist. */
export function isBlocked(policy: PolicyDocument, url: string): boolean {
  return matchesAny(policy.blocklist, url);
}

/** Check if URL is explicitly allowed. */
export function isAllowed(policy: PolicyDocument, url: string): boolean {
  const origin = extractOrigin(url);
  return !!getOriginPolicy(policy, origin);
}