/**
 * Snapshot-first deterministic refs — type definitions.
 *
 * This module implements the snapshot-first action grammar borrowed with
 * attribution from playwright-mcp stable refs, boxes, find, and numbered
 * network and console tools, adapted to raw CDPSession with zero Playwright
 * dependency.
 *
 * Refs are backendDOMNodeId resolved by DOM.resolveNode, never CSS strings.
 * Boxes are viewport-relative pixels from DOM.getBoxModel content-quad centres.
 * Memoisation key is the DOMSnapshot hash (t34) so re-extraction happens only
 * on hash change.
 */

import type { ProtocolMapping } from 'devtools-protocol/types/protocol-mapping.js';

/** Snapshot capture mode — full tree or token-saver none. */
export type SnapshotMode = 'full' | 'none';

/** Box geometry in viewport pixels (not CSS). */
export interface ViewportBox {
  readonly x: number;
  readonly y: number;
  readonly width: number;
  readonly height: number;
  /** Centre point for click targeting. */
  readonly centerX: number;
  readonly centerY: number;
}

/** A single accessibility node with its stable ref and validated box. */
export interface SnapshotNode {
  /** Stable reference: backendDOMNodeId from DOMSnapshot. */
  readonly ref: number;
  /** Role value from AX tree (e.g., 'button', 'link', 'textbox'). */
  readonly role: string;
  /** Computed accessible name. */
  readonly name: string;
  /** Viewport-relative box, validated (scroll-first on negative/oversized). */
  readonly box: ViewportBox | null;
  /** Ancestor path for context: [{role, name}] from root to parent. */
  readonly ancestorPath: readonly { readonly role: string; readonly name: string }[];
  /** Whether this node is the current activeElement. */
  readonly isActiveElement: boolean;
  /** DOMSnapshot node index for cross-referencing. */
  readonly nodeIndex: number;
}

/** Result of capturing a snapshot. */
export interface CaptureSnapshotResult {
  /** DOMSnapshot hash — the memoisation key. */
  readonly snapshotHash: string;
  /** All captured nodes with refs and boxes. */
  readonly nodes: readonly SnapshotNode[];
  /** Active element ref if available. */
  readonly activeElementRef: number | null;
  /** Total nodes in the raw snapshot (before filtering). */
  readonly totalRawNodes: number;
  /** Nodes filtered out (internal, invisible, etc.). */
  readonly filteredCount: number;
  /** Timestamp of capture. */
  readonly capturedAt: number;
}

/** Options for captureSnapshot. */
export interface CaptureSnapshotOptions {
  /** Capture mode: 'full' returns all nodes, 'none' skips capture entirely. */
  readonly mode: SnapshotMode;
  /** Whether to compute and validate boxes (adds round-trips). */
  readonly boxes: boolean;
  /** Maximum nodes to return (safety cap). */
  readonly maxNodes: number;
  /** Role filter — empty means all roles. */
  readonly roles: readonly string[];
  /** Origin for Redis key namespacing. */
  readonly origin: string;
}

/** Options for findSnapshot. */
export interface FindSnapshotOptions {
  /** Case-insensitive substring match on role/name. */
  readonly text?: string;
  /** Slash-delimited regex with flags (e.g., '/button/i'). */
  readonly regex?: string;
  /** Maximum matches to return. */
  readonly maxMatches: number;
  /** Origin for Redis key namespacing. */
  readonly origin: string;
}

/** Result of findSnapshot. */
export interface FindSnapshotResult {
  /** Matching nodes with ancestor path context. */
  readonly matches: readonly SnapshotNode[];
  /** Whether the snapshot was served from cache (hash unchanged). */
  readonly cached: boolean;
  /** The snapshot hash used. */
  readonly snapshotHash: string;
}

/** Network request ledger entry. */
export interface NetworkRequestEntry {
  /** Sequential request number (1-based). */
  readonly number: number;
  /** Request ID from Network.requestWillBeSent. */
  readonly requestId: string;
  /** HTTP method. */
  readonly method: string;
  /** Request URL. */
  readonly url: string;
  /** Request headers. */
  readonly headers: Record<string, string>;
  /** Request body (if captured). */
  readonly body: string | null;
  /** Response status (when available). */
  readonly status: number | null;
  /** Response headers (when available). */
  readonly responseHeaders: Record<string, string> | null;
  /** Response body (on-demand via getResponseBody). */
  readonly responseBody: string | null;
  /** Timestamp of requestWillBeSent. */
  readonly timestamp: number;
  /** Frame ID where request originated. */
  readonly frameId: string;
  /** Resource type. */
  readonly resourceType: string;
}

/** Console message entry. */
export interface ConsoleMessageEntry {
  /** Sequential message number. */
  readonly number: number;
  /** Console API type: log, error, warning, info, debug, etc. */
  readonly type: string;
  /** Message level for filtering: error, warning, info, debug (inclusive). */
  readonly level: 'error' | 'warning' | 'info' | 'debug';
  /** Message text. */
  readonly text: string;
  /** Location (url, line, column) if available. */
  readonly location: { readonly url: string; readonly line: number; readonly column: number } | null;
  /** Timestamp. */
  readonly timestamp: number;
}

/** Network ledger state. */
export interface NetworkLedgerState {
  /** All captured requests in order. */
  readonly requests: readonly NetworkRequestEntry[];
  /** Next request number. */
  readonly nextNumber: number;
  /** Whether Network.enable is active. */
  readonly enabled: boolean;
}

/** Console ledger state. */
export interface ConsoleLedgerState {
  /** All captured messages in order. */
  readonly messages: readonly ConsoleMessageEntry[];
  /** Next message number. */
  readonly nextNumber: number;
  /** Minimum level to capture (inclusive: error < warning < info < debug). */
  readonly minLevel: 'error' | 'warning' | 'info' | 'debug';
  /** Whether Console.enable is active. */
  readonly enabled: boolean;
}

/** Redis cache entry for a snapshot. */
export interface SnapshotCacheEntry {
  /** The capture result. */
  readonly capture: CaptureSnapshotResult;
  /** Redis key used. */
  readonly key: string;
  /** Hit counter. */
  readonly hits: number;
  /** Created timestamp. */
  readonly createdAt: number;
  /** Last accessed timestamp. */
  readonly lastAccessedAt: number;
}

/** Selector registry entry (extends t44 pattern). */
export interface SelectorRegistryEntry {
  /** Origin (e.g., 'https://example.com'). */
  readonly origin: string;
  /** Role (e.g., 'button'). */
  readonly role: string;
  /** Accessible name. */
  readonly name: string;
  /** Stable ref (backendDOMNodeId). */
  readonly ref: number;
  /** Viewport box. */
  readonly box: ViewportBox | null;
  /** Hit counter. */
  readonly hits: number;
  /** Updated timestamp. */
  readonly updatedAt: number;
}

/** Change event for snapshot invalidation. */
export interface SnapshotChangeEvent {
  /** Origin where change detected. */
  readonly origin: string;
  /** Old snapshot hash. */
  readonly oldHash: string;
  /** New snapshot hash. */
  readonly newHash: string;
  /** Timestamp. */
  readonly timestamp: number;
}

/** Worker message types for t84 DOMParser pattern. */
export type WorkerMessage =
  | { readonly type: 'parse-snapshot'; readonly payload: string; readonly options: CaptureSnapshotOptions }
  | { readonly type: 'find-in-snapshot'; readonly snapshotHash: string; readonly options: FindSnapshotOptions }
  | { readonly type: 'compile-grammar'; readonly nodes: readonly SnapshotNode[] };

/** Worker response types. */
export type WorkerResponse =
  | { readonly type: 'parse-snapshot-result'; readonly result: CaptureSnapshotResult }
  | { readonly type: 'find-in-snapshot-result'; readonly result: FindSnapshotResult }
  | { readonly type: 'compile-grammar-result'; readonly grammar: readonly string[] }
  | { readonly type: 'error'; readonly message: string };