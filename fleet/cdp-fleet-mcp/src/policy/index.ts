/**
 * Policy module exports — Phase _05: Policy, capabilities, secrets,
 * and mission program policy loading.
 *
 * Deny-by-default policy engine with per-origin allow/block, per-capability
 * enable, secrets redaction, output quotas, console filtering, Redis-backed
 * token buckets, circuit breakers, audit streams, and worker enforcement.
 *
 * Extended with mission program policy loading: compiles markdown policy files
 * from the mission `policies/` directory into typed `ProgramPolicySummary`
 * records consumed by the policy engine before any CDP capability is released
 * to the agent.
 */

// Types
export type {
  PolicyVerdict,
  DenialCode,
  CapabilityId,
  ImageResponseMode,
  ConsoleLevel,
  GlobalPolicy,
  OriginPolicy,
  PolicyDocument,
  PolicyMeta,
  CapabilityConfig,
  RedisConfig,
  WorkerEnforcementConfig,
  PolicyContext,
  PolicyResult,
  PolicyAuditEntry,
  TokenBucketState,
  CircuitBreakerState,
  OutputFileEntry,
  SecretsRedactionResult,
  IsolationCheckResult,
  RedactionRiskScore,
  CryptoHashResult,
  PolicyEngine,
  PolicyRedisOps,
  WorkerEnforcementOps,
  ViewportBox,
  OutputQuotaManager,
} from './types.js';

// Engine
export {
  PolicyEngineImpl,
  createPolicyEngine,
  createDefaultPolicyEngine,
  getToolsForCapability,
  toolRequiresCapability,
  getOriginPolicy,
  isBlocked,
  isAllowed,
} from './engine.js';

// Secrets
export {
  SecretsManager,
  createSecretsManager,
  createNoopSecretsManager,
  simpleRedact,
  computeSecretDigest,
} from './secrets.js';

// Outputs
export {
  OutputQuotaManagerImpl,
  createOutputQuotaManager,
  createDefaultOutputQuotaManager,
  formatBytes,
} from './outputs.js';

// Redis
export {
  PolicyRedisOpsImpl,
  createPolicyRedisOps,
  createNoopPolicyRedisOps,
} from './redis.js';

// Worker
export {
  WorkerEnforcementOpsImpl,
  createWorkerEnforcementOps,
  createNoopWorkerEnforcementOps,
  runPreFlightEnforcement,
  hashForAudit,
} from './worker.js';

// Constants
export const POLICY_VERSION = 1;
export const DEFAULT_POLICY_PATH = './policy.json';

// Mission policy types
export type {
  ProgramPolicySummary,
  ScopeDecision,
  ProgramConstraint,
  ProgramConstraintKind,
} from './types.js';

// Mission policy loader
// @ts-ignore — program-policy-loader ships as .mjs without bundled type declarations
export { loadPoliciesFromDir, loadPolicyForProgram, findProgramPolicyForOrigin } from './program-policy-loader.mjs';

/** Default mission policies directory relative to the project root. */
export const DEFAULT_MISSION_POLICIES_DIR = './policies';

/** Policy capability to tool mapping (from policy.json capabilities section). */
export const CAPABILITY_TOOLS: Record<string, readonly string[]> = {
  snapshot: [
    'cdp_03_axtree_navigation',
    'cdp_34_dom_snapshot_diffing',
    'cdp_58_ax_action_grammar_compiler',
    'cdp_70_deterministic_frame_capture',
  ],
  pdf: ['cdp_52_deterministic_document_factory'],
  vision: [
    'cdp_31_screencast_telemetry',
    'cdp_70_deterministic_frame_capture',
  ],
  devtools: [
    'cdp_32_compositor_memory_forensics',
    'cdp_33_cpu_flamegraph',
    'cdp_64_trace_backed_sla',
  ],
  network: [
    'cdp_02_live_api_payload_harvesting',
    'cdp_11_websocket_frame_interception',
    'cdp_36_speculation_preload_injection',
    'cdp_57_websocket_typed_bus',
  ],
  console: ['cdp_66_console_error_auto_rollback'],
  storage: [
    'cdp_05_auth_session_persistence',
    'cdp_12_cookie_trust_token_extraction',
    'cdp_13_indexeddb_harvest',
    'cdp_60_local_db_bulk_exfiltration',
  ],
};

/** Check if a tool name is a catalog tool (1-90). */
export function isCatalogTool(name: string): boolean {
  return /^cdp_\d+_[a-z_]+$/.test(name) && name !== 'cdp_connect' && name !== 'cdp_disconnect' && name !== 'cdp_status' && name !== 'cdp_list_targets' && name !== 'cdp_new_target';
}

/** Extract tool ID from catalog tool name. */
export function extractToolId(name: string): number | null {
  const match = name.match(/^cdp_(\d+)_/);
  return match ? Number(match[1]) : null;
}

/** Default console level ordering. */
export const CONSOLE_LEVEL_ORDER = ['error', 'warning', 'info', 'debug'] as const;

/** Default image response modes. */
export const IMAGE_RESPONSE_MODES = ['allow', 'omit', 'only'] as const;