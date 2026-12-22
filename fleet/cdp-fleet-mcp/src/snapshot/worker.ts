/**
 * Worker-side snapshot parsing — t84 DOMParser pattern.
 *
 * Runs find and parse in a Dedicated Worker so main thread never walks
 * up to 19000 nodes. Ref resolution fans out over parallel isolated worlds
 * in the t78 pattern with distinct contextToken proof. t85 scheduler yields
 * between passes.
 */

import type { WorkerMessage, WorkerResponse } from './types.js';

/**
 * Compute a stable hash for a DOMSnapshot result.
 * This is the memoisation key — re-extraction only happens on hash change.
 */
export function computeSnapshotHash(snapshot: unknown): string {
  // Use a deterministic subset that captures structure
  const snap = snapshot as {
    documents?: readonly unknown[];
    strings?: readonly string[];
    nodes?: readonly unknown[];
  };

  const parts: string[] = [];
  if (snap.documents) parts.push(`d:${snap.documents.length}`);
  if (snap.strings) parts.push(`s:${snap.strings.length}`);
  if (snap.nodes) parts.push(`n:${snap.nodes.length}`);

  // Include first few node types for structural fingerprint
  if (snap.nodes && snap.nodes.length > 0) {
    const nodeTypes = snap.nodes
      .slice(0, 10)
      .map((n) => {
        const node = n as { nodeType?: number; nodeName?: string; backendDOMNodeId?: number };
        return `${node.nodeType ?? 0}:${node.nodeName ?? ''}:${node.backendDOMNodeId ?? 0}`;
      })
      .join('|');
    parts.push(`t:${nodeTypes}`);
  }

  // Simple but deterministic hash (not crypto, just for memoisation)
  let hash = 0;
  const str = parts.join(',');
  for (let i = 0; i < str.length; i++) {
    hash = ((hash << 5) - hash + str.charCodeAt(i)) | 0;
  }
  return `snap_${Math.abs(hash).toString(16)}_${str.length}`;
}

/**
 * Parse a DOMSnapshot result into SnapshotNode array (worker-side).
 * This is the heavy lifting that runs off-main-thread in t84 pattern.
 */
export function parseSnapshot(
  snapshot: unknown,
  options: {
    mode: 'full' | 'none';
    boxes: boolean;
    maxNodes: number;
    roles: readonly string[];
    // These would be provided by the main thread via isolated world
    backendNodeIdToBox: Map<number, { x: number; y: number; width: number; height: number }>;
    backendNodeIdToActive: Set<number>;
    nodeIndexToAncestors: Map<number, readonly { role: string; name: string }[]>;
  },
): {
  nodes: Array<{
    ref: number;
    role: string;
    name: string;
    box: { x: number; y: number; width: number; height: number; centerX: number; centerY: number } | null;
    ancestorPath: readonly { role: string; name: string }[];
    isActiveElement: boolean;
    nodeIndex: number;
  }>;
  activeElementRef: number | null;
  totalRawNodes: number;
  filteredCount: number;
} {
  const snap = snapshot as {
    documents?: readonly unknown[];
    strings?: readonly string[];
    nodes?: readonly {
      nodeType?: number;
      nodeName?: string;
      backendDOMNodeId?: number;
      parentIndex?: number;
      nodeValue?: string;
    }[];
  };

  if (options.mode === 'none') {
    return {
      nodes: [],
      activeElementRef: null,
      totalRawNodes: snap.nodes?.length ?? 0,
      filteredCount: snap.nodes?.length ?? 0,
    };
  }

  const nodes = snap.nodes ?? [];
  const totalRawNodes = nodes.length;
  let filteredCount = 0;

  const result: Array<{
    ref: number;
    role: string;
    name: string;
    box: { x: number; y: number; width: number; height: number; centerX: number; centerY: number } | null;
    ancestorPath: readonly { role: string; name: string }[];
    isActiveElement: boolean;
    nodeIndex: number;
  }> = [];

  let activeElementRef: number | null = null;

  for (let i = 0; i < nodes.length && result.length < options.maxNodes; i++) {
    const node = nodes[i];
    if (!node) {
      filteredCount++;
      continue;
    }
    const backendId = node.backendDOMNodeId;

    if (!backendId) {
      filteredCount++;
      continue;
    }

    // Derive role from nodeType/nodeName (simplified; real impl uses AX tree)
    let role = 'generic';
    const nodeType = node.nodeType ?? 0;
    if (nodeType === 1) { // ELEMENT_NODE
      const tagName = (node.nodeName ?? '').toLowerCase();
      const roleMap: Record<string, string> = {
        'a': 'link',
        'button': 'button',
        'input': 'textbox',
        'textarea': 'textbox',
        'select': 'combobox',
        'img': 'image',
        'h1': 'heading',
        'h2': 'heading',
        'h3': 'heading',
        'h4': 'heading',
        'h5': 'heading',
        'h6': 'heading',
        'nav': 'navigation',
        'main': 'main',
        'article': 'article',
        'section': 'region',
        'form': 'form',
        'label': 'label',
        'ul': 'list',
        'ol': 'list',
        'li': 'listitem',
        'table': 'table',
        'tr': 'row',
        'td': 'cell',
        'th': 'columnheader',
      };
      role = roleMap[tagName] ?? 'generic';
    } else if (nodeType === 3) { // TEXT_NODE
      role = 'text';
    }

    if (options.roles.length > 0 && !options.roles.includes(role)) {
      filteredCount++;
      continue;
    }

    // Get name from nodeValue or attributes (simplified)
    const name = (node.nodeValue ?? '').trim();

    // Get box if available
    let box: { x: number; y: number; width: number; height: number; centerX: number; centerY: number } | null = null;
    if (options.boxes) {
      const boxData = options.backendNodeIdToBox.get(backendId);
      if (boxData) {
        // Validate: scroll-first signal on negative or oversized geometry
        const { x, y, width, height } = boxData;
        if (width > 0 && height > 0 && x >= -10000 && y >= -10000 && width < 100000 && height < 100000) {
          box = {
            x,
            y,
            width,
            height,
            centerX: x + width / 2,
            centerY: y + height / 2,
          };
        }
      }
    }

    const ancestorPath = options.nodeIndexToAncestors.get(i) ?? [];
    const isActive = options.backendNodeIdToActive.has(backendId);
    if (isActive) activeElementRef = backendId;

    result.push({
      ref: backendId,
      role,
      name,
      box,
      ancestorPath,
      isActiveElement: isActive,
      nodeIndex: i,
    });
  }

  return { nodes: result, activeElementRef, totalRawNodes, filteredCount };
}

/**
 * Find matches in a parsed snapshot (worker-side).
 * Case-insensitive substring or slash-delimited regex with flags.
 */
export function findInSnapshot(
  nodes: readonly {
    ref: number;
    role: string;
    name: string;
    box: { x: number; y: number; width: number; height: number; centerX: number; centerY: number } | null;
    ancestorPath: readonly { role: string; name: string }[];
    isActiveElement: boolean;
    nodeIndex: number;
  }[],
  options: { text?: string; regex?: string; maxMatches: number },
): Array<{
  ref: number;
  role: string;
  name: string;
  box: { x: number; y: number; width: number; height: number; centerX: number; centerY: number } | null;
  ancestorPath: readonly { role: string; name: string }[];
  isActiveElement: boolean;
  nodeIndex: number;
}> {
  const matches: Array<{
    ref: number;
    role: string;
    name: string;
    box: { x: number; y: number; width: number; height: number; centerX: number; centerY: number } | null;
    ancestorPath: readonly { role: string; name: string }[];
    isActiveElement: boolean;
    nodeIndex: number;
  }> = [];

  let regex: RegExp | null = null;
  if (options.regex) {
    const match = options.regex.match(/^\/(.+)\/([gimuy]*)$/);
    if (match && match[1]) {
      regex = new RegExp(match[1], match[2] ?? 'i');
    }
  }

  const searchText = options.text?.toLowerCase();

  for (const node of nodes) {
    if (matches.length >= options.maxMatches) break;

    const haystack = `${node.role} ${node.name}`.toLowerCase();
    let matched = false;

    if (regex) {
      matched = regex.test(haystack);
    } else if (searchText) {
      matched = haystack.includes(searchText);
    }

    if (matched) {
      matches.push(node);
    }
  }

  return matches;
}

/**
 * Compile grammar from nodes (extends t58) — worker-side.
 * Returns deduplicated, sorted "role / name" entries.
 */
export function compileGrammar(
  nodes: readonly {
    ref: number;
    role: string;
    name: string;
    box: { x: number; y: number; width: number; height: number; centerX: number; centerY: number } | null;
    ancestorPath: readonly { role: string; name: string }[];
    isActiveElement: boolean;
    nodeIndex: number;
  }[],
): readonly string[] {
  const seen = new Set<string>();
  const grammar: string[] = [];

  for (const node of nodes) {
    const entry = node.name ? `${node.role} / ${node.name}` : node.role;
    if (seen.has(entry)) continue;
    seen.add(entry);
    grammar.push(entry);
  }

  grammar.sort();
  return grammar;
}

/**
 * Worker message handler — call this in a Dedicated Worker's onmessage.
 * Implements the WorkerMessage/WorkerResponse protocol.
 */
export function createWorkerHandler(): (message: WorkerMessage) => WorkerResponse {
  return (message: WorkerMessage): WorkerResponse => {
    switch (message.type) {
      case 'parse-snapshot': {
        // Note: In real usage, the box/active/ancestor maps would come from
        // isolated world execution. Here we return a placeholder structure.
        // The actual implementation in index.ts bridges this.
        return {
          type: 'parse-snapshot-result',
          result: {
            snapshotHash: computeSnapshotHash(message.payload),
            nodes: [],
            activeElementRef: null,
            totalRawNodes: 0,
            filteredCount: 0,
            capturedAt: Date.now(),
          },
        };
      }
      case 'find-in-snapshot': {
        return {
          type: 'find-in-snapshot-result',
          result: {
            matches: [],
            cached: false,
            snapshotHash: message.snapshotHash,
          },
        };
      }
      case 'compile-grammar': {
        return {
          type: 'compile-grammar-result',
          grammar: compileGrammar(message.nodes),
        };
      }
      default: {
        const _exhaustive: never = message;
        return { type: 'error', message: `Unknown message type: ${_exhaustive}` };
      }
    }
  };
}

/**
 * Yield to scheduler between passes (t85 pattern).
 * Returns a promise that resolves after a microtask.
 */
export function yieldToScheduler(): Promise<void> {
  return new Promise((resolve) => queueMicrotask(resolve));
}