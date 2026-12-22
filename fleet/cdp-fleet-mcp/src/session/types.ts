/**
 * Session & Profile Manager — type definitions.
 *
 * Implements the session and profile manager borrowed with attribution from
 * playwright-mcp profiles (persistent per-workspace, isolated memory-only,
 * storage-state import, init-page and init-script hooks, extension mode,
 * idle-timeout, shared context), adapted to raw CDP plus the existing SSO relay.
 *
 * Refs are backendDOMNodeId resolved by DOM.resolveNode, never CSS strings.
 * Boxes are viewport-relative pixels from DOM.getBoxModel content-quad centres.
 * Memoisation key is the DOMSnapshot hash (t34) so re-extraction happens only
 * on hash change.
 */

import type { ProtocolMapping } from 'devtools-protocol/types/protocol-mapping.js';
import type { RedisLike } from '../types.js';

/** Profile context type — persistent (disk-backed) or ephemeral (memory-only). */
export type ProfileContext = 'persistent' | 'ephemeral';

/** Session state machine. */
export type SessionState =
  | 'anonymous'
  | 'authenticated'
  | 'relayed'
  | 'leased'
  | 'idled'
  | 'rotated'
  | 'error';

/** Workspace hash for profile isolation. */
export interface WorkspaceHash {
  readonly hash: string;
  readonly createdAt: number;
  readonly profileDir: string;
}

/** Persistent profile metadata. */
export interface PersistentProfile {
  readonly workspaceHash: WorkspaceHash;
  readonly storageStatePath: string;
  readonly cookieCount: number;
  readonly trustTokenCount: number;
  readonly lastLogin: number | null;
  readonly version: number;
}

/** Ephemeral profile metadata. */
export interface EphemeralProfile {
  readonly workspaceHash: WorkspaceHash;
  readonly createdAt: number;
  readonly targetId: string | null;
}

/** Union of profile types. */
export type Profile = PersistentProfile | EphemeralProfile;

/** Target lease information. */
export interface TargetLease {
  readonly key: string;
  readonly targetId: string;
  readonly owner: string;
  readonly acquired: boolean;
  readonly pttlMs: number | null;
  readonly hasDeadline: boolean;
  readonly acquiredAt: number;
}

/** SSO session packet (exported from one target, adopted by others). */
export interface SsoPacket {
  readonly cookies: ReadonlyArray<{
    readonly name: string;
    readonly value: string;
    readonly domain: string;
    readonly path: string;
    readonly secure: boolean;
    readonly httpOnly: boolean;
    readonly expires: number;
  }>;
  readonly trustTokens: ReadonlyArray<{
    readonly type: string;
    readonly value: string;
  }>;
  readonly exportedAt: number;
  readonly sourceTargetId: string;
}

/** SSO rotation event. */
export interface SsoRotationEvent {
  readonly key: string;
  readonly oldSourceTargetId: string;
  readonly newSourceTargetId: string;
  readonly rotatedAt: number;
  readonly cookieCount: number;
}

/** Observer preset tool allowlist (from t03, t05, t11, t12, t30-t35, t39, t70). */
export const OBSERVER_TOOL_ALLOWLIST = [
  'cdp_03_axtree_navigation',
  'cdp_05_auth_session_persistence',
  'cdp_11_websocket_frame_interception',
  'cdp_12_cookie_trust_token_extraction',
  'cdp_30_forensic_response_mirror',
  'cdp_31_screencast_telemetry',
  'cdp_32_compositor_memory_forensics',
  'cdp_33_cpu_flamegraph',
  'cdp_34_dom_snapshot_diffing',
  'cdp_35_event_listener_topology',
  'cdp_39_cssom_forensics',
  'cdp_70_deterministic_frame_capture',
] as const;

/** Init hook configuration. */
export interface InitHooks {
  readonly initPagePath?: string;
  readonly initScriptPath?: string;
}

/** Session configuration. */
export interface SessionConfig {
  readonly workspaceId: string;
  readonly profileContext: ProfileContext;
  readonly initHooks?: InitHooks;
  readonly sharedContext: boolean;
  readonly idleTimeoutMs: number;
  readonly leaseTtlMs: number;
  readonly ssoKey: string;
  readonly ssoTtlSeconds: number;
  readonly ssoIncludeValues: boolean;
  readonly extensionMode: boolean;
  readonly extensionTargetId?: string;
}

/** Result of profile operations. */
export interface ProfileResult {
  readonly ok: boolean;
  readonly profile?: PersistentProfile | EphemeralProfile;
  readonly error?: string;
}

/** Result of lease operations. */
export interface LeaseResult {
  readonly ok: boolean;
  readonly lease?: TargetLease;
  readonly error?: string;
}

/** Result of SSO operations. */
export interface SsoResult {
  readonly ok: boolean;
  readonly exported?: boolean;
  readonly adopted?: boolean;
  readonly cookieCount?: number;
  readonly trustTokenCount?: number;
  readonly ttlSeconds?: number | null;
  readonly rotations?: ReadonlyArray<SsoRotationEvent>;
  readonly error?: string;
}

/** Result of observer operations. */
export interface ObserverResult {
  readonly ok: boolean;
  readonly attached?: boolean;
  readonly targetId?: string;
  readonly targetUrl?: string;
  readonly allowedTools?: ReadonlyArray<string>;
  readonly error?: string;
}

/** Worker heartbeat status. */
export interface WorkerHeartbeat {
  readonly workerId: string;
  readonly beats: number;
  readonly lastBeatAt: number;
  readonly alive: boolean;
}

/** SharedWorker message envelope. */
export interface SharedWorkerEnvelope {
  readonly type: 'cookie-sync' | 'rotation' | 'heartbeat';
  readonly payload: unknown;
  readonly from: string;
  readonly timestamp: number;
}

/** Redis key prefixes for session namespace. */
export const SESSION_REDIS_KEYS = {
  PROFILE: 'session:profile',
  LEASE: 'lock:target',
  SSO: 'sso',
  SSO_ROTATIONS: 'sso:rotations',
  TOKEN_BUCKET: 'session:bucket',
  WORKER_HEARTBEAT: 'session:worker:hb',
  SHARED_WORKER_BUS: 'session:sw:bus',
} as const;

/** Storage state file format (compatible with playwright --storage-state). */
export interface StorageState {
  readonly origins: ReadonlyArray<{
    readonly origin: string;
    readonly localStorage: ReadonlyArray<{ readonly name: string; readonly value: string }>;
    readonly cookies: ReadonlyArray<{
      readonly name: string;
      readonly value: string;
      readonly domain: string;
      readonly path: string;
      readonly expires: number;
      readonly httpOnly: boolean;
      readonly secure: boolean;
      readonly sameSite: 'Strict' | 'Lax' | 'None';
    }>;
  }>;
  readonly version: string;
}

/** Session manager statistics. */
export interface SessionStats {
  readonly activeProfiles: number;
  readonly activeLeases: number;
  readonly ssoKeys: number;
  readonly workerHeartbeats: number;
  readonly rotations: number;
}

/** Shared context configuration. */
export interface SharedContextConfig {
  readonly enabled: boolean;
  readonly coordinatorId: string;
  readonly participantIds: ReadonlyArray<string>;
}