/**
 * Versioned Skill Registry on Redis — type definitions.
 *
 * Implements the skill registry borrowed with attribution from browser-harness
 * small focused skill files, contribution paths, and per-host autoload of at
 * most 10 skills per goto, adapted to measured compounding:
 * skills:{origin}:{mechanic} HASH entries with sha256, source, verifies, hits,
 * fails, and updated_at; skills:hits TimeSeries hit-rate; skills:events STREAM
 * plus PUBLISH fan-out so one discovery wakes N subscribers; goto consults the
 * registry before inventing an approach; the single-layer rule keeps helpers
 * and tools sharing src/snapshot plus src/session with no second CDP
 * implementation.
 */

import type { RedisLike } from '../types.js';

/** Skill state machine. */
export type SkillState =
  | 'miss'
  | 'verifying'
  | 'committed'
  | 'hit'
  | 'fanned-out'
  | 'stale'
  | 'error';

/** A skill registry entry stored in Redis HASH. */
export interface SkillRegistryEntry {
  /** Origin (e.g., 'https://chat.z.ai', '*' for global). */
  readonly origin: string;
  /** Mechanic name (e.g., 'cookies', 'dropdowns', 'shadow_dom'). */
  readonly mechanic: string;
  /** SHA-256 of the skill source file for version pinning. */
  readonly sha256: string;
  /** Path to the skill source file. */
  readonly source: string;
  /** Number of successful fixture verifications. */
  readonly verifies: number;
  /** Hit counter — successful usages from registry. */
  readonly hits: number;
  /** Failure counter — usages that resulted in errors. */
  readonly fails: number;
  /** Last updated timestamp (epoch ms). */
  readonly updatedAt: number;
  /** Role this skill applies to (e.g., 'button', 'link', 'textbox'). */
  readonly role?: string;
  /** Optional: domains the skill operates on. */
  readonly domains?: readonly string[];
  /** Optional: CDP tool IDs the skill uses. */
  readonly toolIds?: readonly number[];
}

/** Proposal for a new or updated skill (stored in STREAM). */
export interface SkillProposal {
  /** Origin the skill targets. */
  readonly origin: string;
  /** Mechanic name. */
  readonly mechanic: string;
  /** SHA-256 of the proposed skill source. */
  readonly sha256: string;
  /** Path to the skill source file. */
  readonly source: string;
  /** Current verification count. */
  readonly verifies: number;
  /** Proposal status. */
  readonly status: 'proposed' | 'verifying' | 'verified' | 'quorum' | 'committed' | 'rejected';
  /** Quorum votes received. */
  readonly quorumVotes: number;
  /** Dissenting observations. */
  readonly dissent: readonly string[];
  /** Whether fixture verification passed. */
  readonly fixturePass: boolean;
  /** Proposed at timestamp. */
  readonly proposedAt: number;
}

/** Skill event types for the STREAM. */
export type SkillEventType =
  | 'discover'
  | 'verify'
  | 'hit'
  | 'miss'
  | 'promote'
  | 'demote'
  | 'expire';

/** Skill event for the skills:events STREAM. */
export interface SkillEvent {
  readonly type: SkillEventType;
  readonly origin: string;
  readonly mechanic: string;
  readonly sha256: string;
  readonly timestamp: number;
  readonly metadata?: Record<string, unknown>;
}

/** Hit rate entry for TimeSeries/ZSET. */
export interface SkillHitRateEntry {
  readonly origin: string;
  readonly mechanic: string;
  readonly sha256: string;
  readonly hits: number;
  readonly fails: number;
  readonly rate: number; // hits / (hits + fails)
  readonly windowMs: number;
  readonly updatedAt: number;
}

/** Redis key builders. */
export const SKILL_KEYS = {
  /** HASH: skills:{origin}:{mechanic} -> field = sha256, value = JSON entry */
  registry: (origin: string, mechanic: string): string => {
    const safeOrigin = origin.replace(/[^a-zA-Z0-9.-]/g, '_');
    const safeMechanic = mechanic.replace(/[^a-zA-Z0-9_-]/g, '_');
    return `skills:${safeOrigin}:${safeMechanic}`;
  },

  /** STREAM: skills:events — all skill lifecycle events */
  eventsStream: 'skills:events',

  /** STREAM: skill:proposal — promotion pipeline proposals */
  proposalStream: 'skill:proposal',

  /** TimeSeries/ZSET: skills:hits — hit rate tracking */
  hitsTimeseries: 'skills:hits',

  /** PUBLISH channel: skills:{origin} — fan-out for discovery */
  fanoutChannel: (origin: string): string => {
    const safeOrigin = origin.replace(/[^a-zA-Z0-9.-]/g, '_');
    return `skills:${safeOrigin}`;
  },

  /** SET NX PX: verify:lease:{origin}:{mechanic} — single-writer verification lease */
  verifyLease: (origin: string, mechanic: string): string => {
    const safeOrigin = origin.replace(/[^a-zA-Z0-9.-]/g, '_');
    const safeMechanic = mechanic.replace(/[^a-zA-Z0-9_-]/g, '_');
    return `verify:lease:${safeOrigin}:${safeMechanic}`;
  },
} as const;

/** Maximum skills returned per goto consultation (browser-harness BH_DOMAIN_SKILLS=1). */
export const MAX_SKILLS_PER_GOTO = 10;

/** Default TTL for skill registry entries (24 hours). */
export const SKILL_TTL_SECONDS = 86400;

/** Default TTL for verification lease (5 minutes). */
export const VERIFY_LEASE_TTL_MS = 300000;

/** Skill lookup result. */
export interface SkillLookupResult {
  /** Whether a skill was found. */
  readonly found: boolean;
  /** The skill entry if found. */
  readonly entry?: SkillRegistryEntry;
  /** Whether this was a cache hit (served from Redis). */
  readonly cacheHit: boolean;
  /** Whether the skill needs re-verification (stale SHA). */
  readonly stale: boolean;
  /** Skills suggested for this origin (up to MAX_SKILLS_PER_GOTO). */
  readonly suggestions: readonly SkillRegistryEntry[];
}

/** Skill verification result. */
export interface SkillVerificationResult {
  /** Whether verification passed. */
  readonly passed: boolean;
  /** The verified entry (with incremented verifies). */
  readonly entry?: SkillRegistryEntry;
  /** Error message if failed. */
  readonly error?: string;
  /** Number of quorum votes achieved. */
  readonly quorumVotes: number;
}

/** Skill promotion pipeline result. */
export interface SkillPromotionResult {
  /** Whether the skill was committed. */
  readonly committed: boolean;
  /** The committed entry if successful. */
  readonly entry?: SkillRegistryEntry;
  /** Current pipeline stage. */
  readonly stage: 'proposed' | 'verifying' | 'quorum' | 'committed' | 'rejected';
  /** Dissenting observations. */
  readonly dissent: readonly string[];
  /** Quorum votes. */
  readonly quorumVotes: number;
}

/** Worker message types for skill registry operations. */
export type SkillRegistryWorkerMessage =
  | { readonly type: 'lookup-skill'; readonly origin: string; readonly mechanic: string; readonly role?: string }
  | { readonly type: 'verify-skill'; readonly origin: string; readonly mechanic: string; readonly sha256: string; readonly source: string }
  | { readonly type: 'promote-skill'; readonly proposal: SkillProposal }
  | { readonly type: 'compile-suggestions'; readonly origin: string; readonly role?: string; readonly maxResults: number };

/** Worker response types. */
export type SkillRegistryWorkerResponse =
  | { readonly type: 'lookup-skill-result'; readonly result: SkillLookupResult }
  | { readonly type: 'verify-skill-result'; readonly result: SkillVerificationResult }
  | { readonly type: 'promote-skill-result'; readonly result: SkillPromotionResult }
  | { readonly type: 'compile-suggestions-result'; readonly suggestions: readonly SkillRegistryEntry[] }
  | { readonly type: 'error'; readonly message: string };