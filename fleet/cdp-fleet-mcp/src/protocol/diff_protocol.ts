/**
 * Protocol Diff Engine — P1 Implementation: Protocol Diff Gates.
 *
 * Pure diff engine. No Redis, no CDP, no filesystem.
 * Takes two parsed Protocol objects, returns a typed diff.
 *
 * Borrowed with attribution from the P1/P0 Implementation design spec (2026-10-22).
 *
 * Design rule: this file must be pure so it can be:
 *   - unit-tested without a browser
 *   - called from a worker
 *   - reused by future protocol sources (WebKit, Firefox, Chrome for Testing)
 *
 * Established Redis namespace (used by protocol_store.ts, not here): proto:.
 */

// ---------------------------------------------------------------------------
// Protocol shape (parsed from browser_protocol.json / js_protocol.json)
// ---------------------------------------------------------------------------

export interface ProtocolParam {
  readonly name: string;
  readonly type?: string;
  readonly $ref?: string;
  readonly optional?: boolean;
  readonly deprecated?: boolean;
}

export interface ProtocolCommand {
  readonly name: string;
  readonly deprecated?: boolean;
  readonly parameters?: readonly ProtocolParam[];
  readonly returns?: readonly ProtocolParam[];
}

export interface ProtocolEvent {
  readonly name: string;
  readonly deprecated?: boolean;
  readonly parameters?: readonly ProtocolParam[];
}

export interface ProtocolDomain {
  readonly domain: string;
  readonly commands?: readonly ProtocolCommand[];
  readonly events?: readonly ProtocolEvent[];
  readonly deprecated?: boolean;
}

export interface ProtocolVersion {
  readonly major: string;
  readonly minor: string;
}

export interface Protocol {
  readonly version: ProtocolVersion;
  readonly domains: readonly ProtocolDomain[];
}

// ---------------------------------------------------------------------------
// Diff change types
// Every change kind maps to a distinct risk level for the gate.
// ---------------------------------------------------------------------------

export type ChangeKind =
  | 'DOMAIN_REMOVED'
  | 'DOMAIN_DEPRECATED'
  | 'METHOD_REMOVED'
  | 'METHOD_DEPRECATED'
  | 'METHOD_SIGNATURE_CHANGED'
  | 'EVENT_REMOVED'
  | 'EVENT_DEPRECATED'
  | 'ENABLE_COMMAND_REMOVED'
  | 'ENABLE_COMMAND_DEPRECATED';

export interface DiffChange {
  readonly kind: ChangeKind;
  readonly domain: string;
  readonly name?: string;
  readonly note?: string;
  readonly prev_sig?: string;
  readonly next_sig?: string;
}

export interface ProtocolDiff {
  readonly prev_version: string;
  readonly next_version: string;
  readonly ts: number;
  readonly changes: readonly DiffChange[];
  readonly counts: Record<ChangeKind, number>;
}

// ---------------------------------------------------------------------------
// Signature normalization
//
// Two commands with the "same" signature but different param order are NOT
// safe to swap. But two commands with different `description` fields ARE.
// So we normalize to: name:type:required? in declared order.
// ---------------------------------------------------------------------------

function normalizeParam(p: ProtocolParam): string {
  const type = p.$ref ?? p.type ?? 'unknown';
  const optional = p.optional ? '?' : '!';
  return `${p.name}:${type}:${optional}`;
}

function commandSignature(cmd: ProtocolCommand): string {
  const params = (cmd.parameters ?? []).map(normalizeParam).join(',');
  const returns = (cmd.returns ?? []).map(normalizeParam).join(',');
  return `(${params})->(${returns})`;
}

// ---------------------------------------------------------------------------
// Main diff
// ---------------------------------------------------------------------------

export function diffProtocols(prev: Protocol, next: Protocol): ProtocolDiff {
  const changes: DiffChange[] = [];

  const prevDomains = new Map<string, ProtocolDomain>(
    prev.domains.map((d) => [d.domain, d]),
  );
  const nextDomains = new Map<string, ProtocolDomain>(
    next.domains.map((d) => [d.domain, d]),
  );

  // --- Domain-level ---
  for (const [domainName, prevDomain] of prevDomains) {
    const nextDomain = nextDomains.get(domainName);

    if (!nextDomain) {
      changes.push({ kind: 'DOMAIN_REMOVED', domain: domainName });
      continue;
    }

    if (nextDomain.deprecated === true && prevDomain.deprecated !== true) {
      changes.push({
        kind: 'DOMAIN_DEPRECATED',
        domain: domainName,
        note: 'domain marked deprecated upstream',
      });
    }

    diffDomain(prevDomain, nextDomain, changes);
  }

  // --- Counts ---
  const counts: Record<ChangeKind, number> = {
    DOMAIN_REMOVED: 0,
    DOMAIN_DEPRECATED: 0,
    METHOD_REMOVED: 0,
    METHOD_DEPRECATED: 0,
    METHOD_SIGNATURE_CHANGED: 0,
    EVENT_REMOVED: 0,
    EVENT_DEPRECATED: 0,
    ENABLE_COMMAND_REMOVED: 0,
    ENABLE_COMMAND_DEPRECATED: 0,
  };
  for (const c of changes) {
    counts[c.kind] += 1;
  }

  return {
    prev_version: `${prev.version.major}.${prev.version.minor}`,
    next_version: `${next.version.major}.${next.version.minor}`,
    ts: Date.now(),
    changes,
    counts,
  };
}

function diffDomain(
  prevDomain: ProtocolDomain,
  nextDomain: ProtocolDomain,
  changes: DiffChange[],
): void {
  const domainName = prevDomain.domain;

  const prevCmds = new Map<string, ProtocolCommand>(
    (prevDomain.commands ?? []).map((c) => [c.name, c]),
  );
  const nextCmds = new Map<string, ProtocolCommand>(
    (nextDomain.commands ?? []).map((c) => [c.name, c]),
  );

  // --- METHOD_REMOVED / METHOD_DEPRECATED / METHOD_SIGNATURE_CHANGED ---
  for (const [cmdName, prevCmd] of prevCmds) {
    const nextCmd = nextCmds.get(cmdName);

    if (!nextCmd) {
      changes.push({ kind: 'METHOD_REMOVED', domain: domainName, name: cmdName });
      continue;
    }

    if (nextCmd.deprecated === true && prevCmd.deprecated !== true) {
      changes.push({
        kind: 'METHOD_DEPRECATED',
        domain: domainName,
        name: cmdName,
        note: (nextCmd as { description?: string }).description?.slice(0, 120),
      });
    }

    const prevSig = commandSignature(prevCmd);
    const nextSig = commandSignature(nextCmd);
    if (prevSig !== nextSig) {
      changes.push({
        kind: 'METHOD_SIGNATURE_CHANGED',
        domain: domainName,
        name: cmdName,
        prev_sig: prevSig,
        next_sig: nextSig,
      });
    }
  }

  // --- ENABLE_COMMAND_REMOVED / ENABLE_COMMAND_DEPRECATED ---
  // Special case: every domain calls .enable(). If that specific command
  // changes shape, ALL tools depending on that domain break at init time.
  const prevEnable = prevCmds.get('enable');
  const nextEnable = nextCmds.get('enable');
  if (prevEnable && !nextEnable) {
    changes.push({ kind: 'ENABLE_COMMAND_REMOVED', domain: domainName });
  } else if (
    prevEnable &&
    nextEnable &&
    nextEnable.deprecated === true &&
    prevEnable.deprecated !== true
  ) {
    changes.push({
      kind: 'ENABLE_COMMAND_DEPRECATED',
      domain: domainName,
      name: 'enable',
    });
  }

  // --- EVENT_REMOVED / EVENT_DEPRECATED ---
  const prevEvts = new Map<string, ProtocolEvent>(
    (prevDomain.events ?? []).map((e) => [e.name, e]),
  );
  const nextEvts = new Map<string, ProtocolEvent>(
    (nextDomain.events ?? []).map((e) => [e.name, e]),
  );

  for (const [evtName, prevEvt] of prevEvts) {
    const nextEvt = nextEvts.get(evtName);
    if (!nextEvt) {
      changes.push({ kind: 'EVENT_REMOVED', domain: domainName, name: evtName });
      continue;
    }
    if (nextEvt.deprecated === true && prevEvt.deprecated !== true) {
      changes.push({
        kind: 'EVENT_DEPRECATED',
        domain: domainName,
        name: evtName,
      });
    }
  }
}
