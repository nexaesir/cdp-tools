/**
 * Policy, capabilities, secrets — type definitions.
 *
 * Implements deny-by-default policy borrowed with attribution from playwright-mcp
 * caps, allowed/blocked origins, secrets redaction, image responses, output-dir
 * quotas, console levels, and viewport sizing, adapted to fail-closed enforcement.
 *
 * Namespaces used (existing only): audit:policy, policy:bucket, policy:breaker
 *
 * Extended with mission policy: per-program policy enforcement constraints
 * (program_name, scope_decision, tool whitelist, deny rules) consumed by the
 * fleet policy engine before any CDP capability is released to the agent.
 */

import type { RedisLike } from '../types.js';

/** Policy evaluation verdict. */
export type PolicyVerdict = 'allow' | 'deny';

/** Policy denial reason codes. */
export type DenialCode =
  | 'ORIGIN_BLOCKED'
  | 'ORIGIN_NOT_ALLOWED'
  | 'CAPABILITY_DISABLED'
  | 'TOKEN_BUCKET_EXHAUSTED'
  | 'CIRCUIT_BREAKER_OPEN'
  | 'OUTPUT_QUOTA_EXCEEDED'
  | 'CONSOLE_LEVEL_FILTERED'
  | 'SECRET_REDACTED'
  | 'REDIRECT_TO_BLOCKED'
  | 'LIVE_VIEW_DISABLED';

/** Capability identifiers. */
export type CapabilityId =
  | 'snapshot'
  | 'pdf'
  | 'vision'
  | 'devtools'
  | 'network'
  | 'console'
  | 'storage';

/** Mission program scope decision. */
export type ScopeDecision =
  | 'in_scope'
  | 'out_of_scope'
  | 'conditional_in_scope'
  | 'defer';

/** Program scope constraint kinds. */
export type ProgramConstraintKind =
  | 'asset'
  | 'feature'
  | 'vulnerability'
  | 'behavior'
  | 'reward';

/** Program constraint entry from a mission policy file. */
export interface ProgramConstraint {
  readonly kind: ProgramConstraintKind;
  readonly summary: string;
  readonly detail?: string;
}

/** Mission program policy summary read from a markdown policy file. */
export interface ProgramPolicySummary {
  readonly programName: string;
  readonly source?: string;
  readonly scopeDecision: ScopeDecision;
  readonly constraints: readonly ProgramConstraint[];
  readonly requiresAuth?: boolean;
  readonly requiresOwnedAccount?: boolean;
  readonly prohibitedWithoutAuthorization?: readonly string[];
  readonly proofOfOwnershipRequired?: boolean;
  readonly lastReviewed?: string;
}

/** Image response handling mode. */
export type ImageResponseMode = 'allow' | 'omit' | 'only';

/** Console severity levels (inclusive filter: error < warning < info < debug). */
export type ConsoleLevel = 'error' | 'warning' | 'info' | 'debug';

/** Global policy configuration. */
export interface GlobalPolicy {
  readonly defaultAction: PolicyVerdict;
  readonly exposeLiveView: boolean;
  readonly consoleLevel: ConsoleLevel;
  readonly userAgent: string;
  readonly viewport: ViewportConfig;
  readonly outputDir: string;
  readonly outputMaxSizeBytes: number;
  readonly imageResponses: ImageResponseMode;
  readonly secrets: SecretsConfig;
  readonly tokenBucket: TokenBucketConfig;
  readonly circuitBreaker: CircuitBreakerConfig;
}

/** Viewport configuration. */
export interface ViewportConfig {
  readonly width: number;
  readonly height: number;
  readonly deviceScaleFactor: number;
  readonly mobile: boolean;
}

/** Secrets redaction configuration. */
export interface SecretsConfig {
  readonly enabled: boolean;
  readonly dotenvPath: string;
  readonly redactionToken: string;
  readonly auditDigestsOnly: boolean;
}

/** Token bucket configuration. */
export interface TokenBucketConfig {
  readonly defaultCapacity: number;
  readonly defaultRefillPerMinute: number;
  readonly ttlSeconds: number;
}

/** Circuit breaker configuration. */
export interface CircuitBreakerConfig {
  readonly enabled: boolean;
  readonly windowMs: number;
  readonly errorThreshold: number;
  readonly tripAction: 'pause_promotions' | 'deny_all' | 'alert_only';
}

/** Per-origin policy configuration. */
export interface OriginPolicy {
  readonly action: PolicyVerdict;
  readonly capabilities: readonly CapabilityId[];
  readonly tokenBucket?: { readonly capacity: number; readonly refillPerMinute: number };
  readonly redirectRecheck: boolean;
}

/** Complete policy document. */
export interface PolicyDocument {
  readonly version: number;
  readonly meta: PolicyMeta;
  readonly global: GlobalPolicy;
  readonly origins: Record<string, OriginPolicy>;
  readonly blocklist: readonly string[];
  readonly allowlist: readonly string[];
  readonly capabilities: Record<CapabilityId, CapabilityConfig>;
  readonly redis: RedisConfig;
  readonly workerEnforcement: WorkerEnforcementConfig;
}

/** Policy metadata. */
export interface PolicyMeta {
  readonly created: string;
  readonly source: string;
  readonly failClosed: boolean;
}

/** Capability configuration. */
export interface CapabilityConfig {
  readonly description: string;
  readonly tools: readonly string[];
}

/** Redis configuration. */
export interface RedisConfig {
  readonly enabled: boolean;
  readonly namespaces: {
    readonly audit: string;
    readonly tokenBucket: string;
    readonly circuitBreaker: string;
    readonly skills: string;
  };
}

/** Worker enforcement configuration. */
export interface WorkerEnforcementConfig {
  readonly enabled: boolean;
  readonly isolationCheck: string;
  readonly redactionOverlay: boolean;
  readonly subtleCryptoHashing: boolean;
  readonly riskScoreThreshold: number;
}

/** Policy evaluation context. */
export interface PolicyContext {
  readonly toolName: string;
  readonly toolId: number;
  readonly origin: string;
  readonly capability?: CapabilityId;
  readonly redirectUrl?: string;
  readonly requestSize?: number;
  readonly consoleLevel?: ConsoleLevel;
  readonly hasSecrets?: boolean;
}

/** Policy evaluation result. */
export interface PolicyResult {
  readonly verdict: PolicyVerdict;
  readonly reason?: DenialCode;
  readonly message: string;
  readonly matchedOrigin?: string;
  readonly matchedCapability?: CapabilityId;
  readonly tokenBucketRemaining?: number;
  readonly circuitBreakerState?: 'closed' | 'open' | 'half-open';
  readonly outputQuotaRemaining?: number;
}

/** Audit log entry for policy decisions. */
export interface PolicyAuditEntry {
  readonly timestamp: number;
  readonly toolName: string;
  readonly toolId: number;
  readonly origin: string;
  readonly verdict: PolicyVerdict;
  readonly reason?: DenialCode;
  readonly capability?: CapabilityId;
  readonly digest: string;
  readonly metadata?: Record<string, unknown>;
}

/** Token bucket state. */
export interface TokenBucketState {
  readonly bucket: string;
  readonly capacity: number;
  readonly remaining: number;
  readonly admitted: boolean;
  readonly ttlSeconds: number | null;
}

/** Circuit breaker state. */
export interface CircuitBreakerState {
  readonly domain: string;
  readonly state: 'closed' | 'open' | 'half-open';
  readonly errorCount: number;
  readonly windowMs: number;
  readonly threshold: number;
  readonly lastTripAt: number | null;
  readonly nextProbeAt: number | null;
}

/** Output file entry for quota tracking. */
export interface OutputFileEntry {
  readonly path: string;
  readonly size: number;
  readonly createdAt: number;
  readonly toolName: string;
}

/** Secrets redaction result. */
export interface SecretsRedactionResult {
  readonly text: string;
  readonly structuredContent: unknown;
  readonly redactedCount: number;
  readonly digests: readonly string[];
}

/** Worker isolation check result. */
export interface IsolationCheckResult {
  readonly pageGlobalsLeaked: boolean;
  readonly worldTag: string | null;
  readonly passed: boolean;
}

/** Redaction overlay risk score. */
export interface RedactionRiskScore {
  readonly placed: number;
  readonly requested: number;
  readonly viewport: { readonly w: number; readonly h: number };
  readonly coveredPixels: number;
  readonly coverageRatio: number;
  readonly riskLevel: 'low' | 'medium' | 'high' | 'critical';
}

/** SubtleCrypto hash result. */
export interface CryptoHashResult {
  readonly algorithm: string;
  readonly inputBytes: number;
  readonly digestHex: string;
  readonly digestBytes: number;
  readonly matchesExpected: boolean | null;
  readonly hmacHex?: string;
  readonly inWorker: boolean;
}

/** Policy engine interface. */
export interface PolicyEngine {
  evaluate(context: PolicyContext): Promise<PolicyResult>;
  loadPolicy(path?: string): Promise<void>;
  getPolicy(): PolicyDocument | null;
  reload(): Promise<void>;
}

/** Redis policy operations interface. */
export interface PolicyRedisOps {
  consumeTokenBucket(origin: string, tokens?: number): Promise<TokenBucketState>;
  getTokenBucketState(origin: string): Promise<TokenBucketState | null>;
  initTokenBucket(origin: string, capacity: number, refillPerMinute: number): Promise<TokenBucketState>;
  recordCircuitBreakerError(domain: string): Promise<CircuitBreakerState>;
  getCircuitBreakerState(domain: string): Promise<CircuitBreakerState | null>;
  resetCircuitBreaker(domain: string): Promise<void>;
  appendAuditEntry(entry: PolicyAuditEntry): Promise<{ ok: boolean; streamId: string | null }>;
  getAuditEntries(count?: number): Promise<readonly PolicyAuditEntry[]>;
}

/** Worker enforcement operations interface. */
export interface WorkerEnforcementOps {
  checkIsolation(targetId: string, worldName?: string): Promise<IsolationCheckResult>;
  computeRedactionRisk(boxes: readonly ViewportBox[], viewport: { width: number; height: number }): Promise<RedactionRiskScore>;
  hashInWorker(text: string, algorithm?: string, expectHex?: string, hmacKeyB64?: string): Promise<CryptoHashResult>;
}

/** Viewport box for redaction. */
export interface ViewportBox {
  readonly x: number;
  readonly y: number;
  readonly width: number;
  readonly height: number;
}

/** Output quota manager interface. */
export interface OutputQuotaManager {
  trackWrite(path: string, size: number, toolName: string): Promise<{ ok: boolean; remaining: number; evicted?: string[] }>;
  getQuotaStatus(): Promise<{ used: number; max: number; remaining: number; files: number }>;
  evictOldest(count: number): Promise<string[]>;
}