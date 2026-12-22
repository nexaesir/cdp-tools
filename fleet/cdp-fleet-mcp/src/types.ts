/**
 * cdp-fleet-mcp — shared contract types.
 *
 * Design rule (from the master prompt, constraint 12 and the research pass):
 *   every handler returns a discriminated union, never a bare throw across the
 *   MCP boundary. The MCP SDK converts a thrown exception into `isError: true`
 *   and DROPS the error code and `data` on the floor, so a typed CdpError that
 *   is thrown is a typed CdpError the model never sees. We return it instead.
 */

import type { z } from 'zod';

/** A protocol-level failure, fully typed so the caller can branch on it. */
export interface CdpError {
  /** CDP domain that failed, or a synthetic domain for client-side failures. */
  readonly domain: string;
  /** Protocol method that failed, or the tool-local operation name. */
  readonly method: string;
  /** Stable machine-readable code, e.g. NOT_CONNECTED, INVALID_STATE, TIMEOUT. */
  readonly code: CdpErrorCode;
  /** Human-readable detail. Never contains secrets. */
  readonly message: string;
  /** Whether re-issuing the identical call could plausibly succeed. */
  readonly retriable: boolean;
  /** Tool id that produced the error, when known. */
  readonly tool?: string;
  /** Numeric CDP error code when the browser supplied one. */
  readonly protocolCode?: number;
}

export type CdpErrorCode =
  | 'NOT_CONNECTED'
  | 'NO_TARGET'
  | 'NO_FRAME'
  | 'INVALID_STATE'
  | 'TIMEOUT'
  | 'UNSUPPORTED'
  | 'INVALID_ARGS'
  | 'CDP_REJECTED'
  | 'EVAL_REJECTED'
  | 'REDIS_ERROR'
  | 'FIXTURE_ERROR'
  | 'INTERNAL';

/** Successful handler return. `data` is JSON-serialisable. */
export interface ToolOk<T = unknown> {
  readonly ok: true;
  readonly data: T;
}

/** Failed handler return. */
export interface ToolErr {
  readonly ok: false;
  readonly error: CdpError;
}

export type ToolResult<T = unknown> = ToolOk<T> | ToolErr;

export const ok = <T>(data: T): ToolOk<T> => ({ ok: true, data });
export const err = (
  error: CdpError,
): ToolErr => ({ ok: false, error });

/** Layering from the catalog: L1 leaf operator / L2 supervisor / L3 strategist. */
export type Tier = 'L1' | 'L2' | 'L3' | 'DRIVER';

/** Isolation classification, required by master prompt spec item 11. */
export type IsolationMode = 'isolation' | 'mixed' | 'driver';

/** Minimal Redis surface used by tools 41-45 and the combination family. */
export interface RedisLike {
  call(command: string, ...args: (string | number)[]): Promise<unknown>;
  xadd(
    stream: string,
    id: string,
    ...fields: (string | number)[]
  ): Promise<string>;
  xack(stream: string, group: string, ...ids: string[]): Promise<number>;
  set(
    key: string,
    value: string,
    ...args: (string | number)[]
  ): Promise<'OK' | null>;
  get(key: string): Promise<string | null>;
  del(...keys: string[]): Promise<number>;
  hget(key: string, field: string): Promise<string | null>;
  hset(key: string, ...args: (string | number)[]): Promise<number>;
  hincrby(key: string, field: string, increment: number): Promise<number>;
  hgetall(key: string): Promise<Record<string, string> | null>;
  publish(channel: string, message: string): Promise<number>;
  incrby(key: string, increment: number): Promise<number>;
  expire(key: string, seconds: number): Promise<number>;
  ping(): Promise<string>;
  quit(): Promise<unknown>;
}

/**
 * Mission policy context — per-program policy enforcement constraints, consumed
 * by the fleet policy engine before any CDP capability is released to the agent.

 * Reads the markdown policy files in the mission's `policies/` directory and
 * exposes the compiled program constraints to the policy engine. The policy
 * engine uses these to:
 *   - scope each target to a program policy before probing
 *   - strip tool-get/tool-use of policy-covered capabilities when a target is
 *     out-of-scope under the active program policy
 *   - attach the active program constraints to every CDP event so follow-up
 *     tools can reason about which program rules apply to what they are seeing
 *
 * Imperative hosting rule: "intentionally designed to host untrusted user-
 * supplied data" assets (hs-sites.com, hubspotpagebuilder.com, hubspotpreview.com,
 * cdn.hubspot.net, etc.) are treated as conditional-in-scope only, and only
 * for HubSpot-introduced vulnerabilities that also execute on the connected
 * domain.
 */
export interface ToolContext {
  readonly targetId: string;
  readonly client: import('./client/RawCdpClient.js').RawCdpClient;
  readonly redis: RedisLike | null;
  readonly fixtureOrigin: string;
  /** Scoped listener registration; auto-removed when the tool call settles. */
  readonly listeners: import('./client/RawCdpClient.js').ListenerScope;
  readonly log: (message: string) => void;
  /** Active mission program policy constraints, or null when no policy is loaded. */
  readonly programPolicy: import('./policy/types.js').ProgramPolicySummary | null;
  /** Origin-level scope decision for the current target under the active program policy. */
  readonly programScopeDecision: import('./policy/types.js').ScopeDecision;
}

/**
 * Everything the registry knows about one tool.
 *
 * `S` is the tool's zod schema and the handler argument type is DERIVED from
 * it as `z.output<S>`. This is deliberate: a hand-written argument interface
 * silently disagrees with the schema whenever a field carries `.default()` or
 * `.optional()`, and the disagreement shows up as "possibly undefined" at the
 * call site — or worse, not at all. One schema, one derived type, no drift.
 */
export interface ToolDefinition<S extends z.ZodType = z.ZodType> {
  /** Stable snake_case MCP name. */
  readonly name: string;
  /** Catalog number; the id space is [1..90, 92..100] — 91 is reserved upstream. */
  readonly id: number;
  /** Short catalog title. */
  readonly title: string;
  /**
   * The prompt the model actually reads. Per the MCP SDK guidance this is not
   * documentation — it is the text that decides whether the tool is called, so
   * it names the CDP domains, the effect, and the side that cannot be undone.
   */
  readonly description: string;
  readonly family: number;
  readonly tier: Tier;
  readonly mode: IsolationMode;
  readonly domains: readonly string[];
  /** Injected JS / worker source file under src/js, when the medium is JS. */
  readonly jsAsset?: string;
  readonly inputSchema: S;
  readonly handler: (ctx: ToolContext, args: z.output<S>) => Promise<ToolResult>;
  readonly annotations: {
    readonly readOnlyHint: boolean;
    readonly destructiveHint: boolean;
    readonly idempotentHint: boolean;
    readonly openWorldHint: boolean;
  };
}

/** Arguments accepted by a tool, derived from its schema. */
export type ToolArgs<S extends z.ZodType> = z.output<S>;

/** Registry-facing shape: the schema is opaque, the args are unknown-shaped. */
export type AnyToolDefinition = Omit<ToolDefinition, 'inputSchema' | 'handler'> & {
  readonly inputSchema: z.ZodType;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  readonly handler: (ctx: ToolContext, args: any) => Promise<ToolResult>;
};
/**
 * Identity constructor that ties a tool's schema to its handler signature.
 *
 * TypeScript infers `S` from the `inputSchema` property and then contextually
 * types `handler`'s argument as `z.output<S>`, so `.default()` and `.optional()`
 * on the schema are the single source of truth for what the handler receives.
 * Writing the argument interface by hand instead produces a second, silently
 * divergent contract — this removes the possibility rather than documenting it.
 */
export function defineTool<S extends z.ZodType>(def: ToolDefinition<S>): ToolDefinition<S> {
  return def;
}
