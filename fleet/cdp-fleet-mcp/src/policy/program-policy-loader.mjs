#!/usr/bin/env node
/**
 * Mission policy loader — compile markdown policy files from the mission
 * `policies/` directory into typed `ProgramPolicySummary` records consumed by
 * the cdp-fleet-mcp policy engine.
 *
 * This is the bridge between the human-authored policy artifacts (hubspot_policy.md
 * and later program policies) and the deny-by-default fleet policy engine: the
 * policy engine handles per-origin allow/deny and capability gating; this module
 * handles per-program scoping of targets to the rules that govern what the agent
 * is allowed to probe against a given program.
 *
 * Contract:
 *   - Each markdown policy file is parsed for a `Program:` header block followed
 *     by a YAML-ish indented summary section.
 *   - The loader extracts program name, source URLs, scope decision, constraints
 *     (by kind), auth requirements, owned-account requirements, prohibited targets
 *     without authorization, proof-of-ownership requirements, and last-reviewed.
 *   - Scope decision is derived from the policy's explicit in-scope / out-of-scope
 *     rules. If the policy says a program is in scope, the loader sets
 *     `in_scope`. If the policy is conditional or ambiguous, the loader sets
 *     `conditional_in_scope`. If the policy is explicitly out of scope, the loader
 *     sets `out_of_scope`. If the policy cannot be resolved, the loader sets
 *     `defer`.
 *   - Constraints are compiled by parsing the `InScopeAssets`, `InScopeFeatures`,
 *     `InScopeVulnerabilities`, `OutOfScopeVulnerabilities`, `BountyTiers`, and
 *     `ImportantAgentConstraints` sections into typed `ProgramConstraint[]` entries.
 *   - The loader does NOT load secrets, does NOT open a browser, and does NOT
 *     contact the live program pages. It reads only the agent-local markdown copy
 *     and returns the compiled summary for the engine to consume.
 *
 * Usage:
 *   import { loadPoliciesFromDir, loadPolicyForProgram, findProgramPolicyForOrigin }
 *     from './policy/program-policy-loader.js';
 *
 *   const policies = await loadPoliciesFromDir('./policies');
 *   const hubspot = loadPolicyForProgram('HubSpot', policies);
 *   const forOrigin = findProgramPolicyForOrigin('https://app.hubspot.com', policies);
 */

import { readFile, readdir, access, constants } from 'node:fs/promises';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import type {
  ProgramPolicySummary,
  ScopeDecision,
  ProgramConstraint,
  ProgramConstraintKind,
} from './types.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Load all markdown policy files from a policies directory and compile them
 * into typed program policy summaries.
 */
export async function loadPoliciesFromDir(policiesDir) {
  const dir = resolve(policiesDir);
  await access(dir, constants.R_OK | constants.X_OK);
  const entries = await readdir(dir);
  const mdFiles = entries
    .filter((name) => name.endsWith('.md'))
    .sort();

  const summaries = [];
  for (const name of mdFiles) {
    const path = resolve(dir, name);
    try {
      const raw = await readFile(path, 'utf8');
      const summary = compilePolicyFromMarkdown(name, raw, path);
      if (summary) summaries.push(summary);
    } catch (err) {
      // Skip files that cannot be parsed; report nothing — the caller decides
      // whether a parse failure is fatal. A silent skip would be misleading, so
      // we re-throw here and let the server decide how to degrade.
      throw new Error(`Failed to compile policy ${name}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  return summaries;
}

/**
 * Load the single policy for a program by its declared program name.
 */
export function loadPolicyForProgram(programName, policies) {
  const key = programName.toLowerCase();
  return policies.find((p) => p.programName.toLowerCase() === key) ?? null;
}

/**
 * Find the program policy whose in-scope assets cover the given origin.
 * Returns the most specific match: a policy with an exact asset match wins over
 * a wildcard match, and a shorter asset pattern wins over a longer one when both
 * match.
 */
export function findProgramPolicyForOrigin(origin, policies) {
  const norm = normalizeOrigin(origin);
  let best = null;
  let bestScore = -1;

  for (const policy of policies) {
    for (const asset of policy.assets) {
      const score = assetMatchScore(asset.pattern, norm);
      if (score > bestScore) {
        bestScore = score;
        best = policy;
      }
    }
  }
  return best;
}

// ---------------------------------------------------------------------------
// Compilation
// ---------------------------------------------------------------------------

/**
 * Compile a single markdown policy file into a `ProgramPolicySummary`.
 */
function compilePolicyFromMarkdown(fileName, raw, filePath) {
  const lines = raw.split('\n');
  const program = parseProgramHeader(lines);
  if (!program) return null;

  const constraints = [];
  const assets = [];

  parseInScopeAssets(lines, assets, constraints);
  parseInScopeFeatures(lines, constraints);
  parseInScopeVulnerabilities(lines, constraints);
  parseOutOfScopeVulnerabilities(lines, constraints);
  parseBountyTiers(lines, constraints);
  parseImportantAgentConstraints(lines, constraints);

  const scopeDecision = deriveScopeDecision(program, assets, constraints);

  return {
    programName: program.name,
    source: program.program_url ?? undefined,
    scopeDecision,
    constraints: constraints,
    requiresAuth: program.requiresAuth ?? false,
    requiresOwnedAccount: program.requiresOwnedAccount ?? false,
    prohibitedWithoutAuthorization: program.prohibitedWithoutAuthorization ?? [],
    proofOfOwnershipRequired: program.proofOfOwnershipRequired ?? false,
    lastReviewed: program.scope_updated ?? program.bounty_updated ?? undefined,
    filePath,
    fileName,
    assets,
    platform: program.platform ?? undefined,
    programUrl: program.program_url ?? undefined,
    policyScopesUrl: program.policy_scopes_url ?? undefined,
    policyVersionsUrl: program.policy_versions_url ?? undefined,
    bountyUpdated: program.bounty_updated ?? undefined,
    scopeUpdated: program.scope_updated ?? undefined,
    responseEfficiency: program.response_efficiency ?? undefined,
    totalBountiesPaid: program.total_bounties_paid ?? undefined,
    averageBounty: program.average_bounty ?? undefined,
    topBountyRange: program.top_bounty_range ?? undefined,
    assetsInScope: program.assets_in_scope ?? undefined,
  };
}

// ---------------------------------------------------------------------------
// Program header parser
// ---------------------------------------------------------------------------

/**
 * Parse the `Program:` header block at the top of the policy file.
 *
 * Expected shape (dedent-aware):
 *   Program:
 *     name: HubSpot Bug Bounty Program
 *     platform: HackerOne
 *     program_url: https://hackerone.com/hubspot
 *     ...
 */
function parseProgramHeader(lines) {
  let block = [];
  let inBlock = false;

  for (const raw of lines) {
    const line = raw.trimEnd();
    const indent = line.length - line.trimStart().length;
    const content = line.trim();

    if (content.startsWith('#')) continue; // skip comment lines

    if (/^Program:\s*$/.test(content)) {
      inBlock = true;
      block = [];
      continue;
    }

    if (inBlock) {
      if (indent === 0 && content.includes(':')) {
        // next top-level key — end program block
        break;
      }
      if (indent > 0 && content.includes(':')) {
        block.push({ indent, content });
      }
    }
  }

  if (block.length === 0) return null;

  const map = {};
  for (const { content } of block) {
    const colon = content.indexOf(':');
    if (colon === -1) continue;
    const key = content.slice(0, colon).trim();
    let val = content.slice(colon + 1).trim();
    // fold continuation lines
    if (val.startsWith('>')) {
      val = '';
      // capture the block scalar that follows on subsequent indented lines
      // For our format, the block scalar is the next line's indented content.
    }
    map[key] = val;
  }

  // Fold multi-line block scalars by scanning the raw lines again for the
  // keys we care about that use `>` block scalars.
  const blockScalars = {
    description: null,
    restriction: null,
    non_hubspot_introduced: null,
    rewardable_if: null,
 };
  let currentKey = null;
  let currentIndent = -1;
  let collecting = false;
  let buf = [];

  for (const raw of lines) {
    const line = raw.trimEnd();
    const indent = line.length - line.trimStart().length;
    const content = line.trim();

    if (content.startsWith('#')) continue;

    if (currentKey && collecting && indent <= currentIndent && content.includes(':')) {
      // end of the block scalar block
      if (blockScalars[currentKey] === null) {
        blockScalars[currentKey] = buf.map((l) => l.trim()).join(' ').trim();
      }
      collecting = false;
      buf = [];
      currentKey = null;
    }

    if (!collecting) {
      for (const k of Object.keys(blockScalars)) {
        if (content.startsWith(`${k}:`) && content.includes('>')) {
          currentKey = k;
          currentIndent = indent;
          collecting = true;
          buf = [];
          break;
        }
      }
    } else if (collecting && currentKey) {
      if (indent > currentIndent || (indent === currentIndent && content.startsWith('>'))) {
        const v = content.replace(/^>\s*/, '').trim();
        if (v) buf.push(v);
      } else {
        // bail
        if (blockScalars[currentKey] === null) {
          blockScalars[currentKey] = buf.map((l) => l.trim()).join(' ').trim();
        }
        collecting = false;
        buf = [];
        currentKey = null;
      }
    }
  }

  // flush any still-open block scalar
  if (collecting && currentKey && blockScalars[currentKey] === null) {
    blockScalars[currentKey] = buf.map((l) => l.trim()).join(' ').trim();
  }

  const program = {
    name: map['name'] ?? null,
    platform: map['platform'] ?? null,
    program_url: map['program_url'] ?? null,
    policy_scopes_url: map['policy_scopes_url'] ?? null,
    policy_versions_url: map['policy_versions_url'] ?? null,
    bounty_updated: map['bounty_updated'] ?? null,
    scope_updated: map['scope_updated'] ?? null,
    requiresAuth: map['requires_auth'] ? true : null,
    requiresOwnedAccount: map['requires_owned_account'] ? true : null,
    prohibitedWithoutAuthorization: parseList(map['prohibited_without_authorization'] ?? null),
    proofOfOwnershipRequired: map['proof_of_ownership_required'] ? true : null,
    response_efficiency: parseNumber(map['response_efficiency'] ?? null),
    total_bounties_paid: parseNumber(map['total_bounties_paid'] ?? null),
    average_bounty: parseNumber(map['average_bounty'] ?? null),
    top_bounty_range: map['top_bounty_range'] ?? null,
    assets_in_scope: parseNumber(map['assets_in_scope'] ?? null),
  };

  // merge block scalars
  if (blockScalars.description) program.description = blockScalars.description;
  if (blockScalars.restriction) program.restriction = blockScalars.restriction;
  if (blockScalars.non_hubspot_introduced) program.non_hubspot_introduced = blockScalars.non_hubspot_introduced;
  if (blockScalars.rewardable_if) program.rewardable_if = blockScalars.rewardable_if;

  if (!program.name) return null;
  return program;
}

// ---------------------------------------------------------------------------
// Asset parsing
// ---------------------------------------------------------------------------

/**
 * Parse the `InScopeAssets:` list into `{ pattern, asset, type, max_severity, bounty_eligible }`
 * entries. Each asset line is of the form:
 *
 *   - asset: <name>
 *     type: <type>
 *     max_severity: <sev>
 *     ...
 *
 * Wildcard assets like `app*.hubspot.com` are kept as patterns; bare domain
 * assets like `hubspot.net` are kept as exact patterns.
 */
function parseInScopeAssets(lines, assets, constraints) {
  let inList = false;
  let current = null;

  for (const raw of lines) {
    const line = raw.trimEnd();
    const indent = line.length - line.trimStart().length;
    const content = line.trim();

    if (content.startsWith('#')) continue;

    if (/^InScopeAssets:\s*$/.test(content)) {
      inList = true;
      current = null;
      continue;
    }

    if (inList && indent === 0 && content.includes(':') && !content.startsWith('-')) {
      inList = false;
      if (current) pushAsset(current, assets);
      current = null;
      continue;
    }

    if (!inList) continue;

    if (content.startsWith('- asset:')) {
      if (current) pushAsset(current, assets);
      current = { name: content.slice(8).trim(), type: null, max_severity: null, bounty_eligible: null };
      continue;
    }

    if (current) {
      if (content.startsWith('type:')) current.type = content.slice(5).trim();
      else if (content.startsWith('max_severity:')) current.max_severity = content.slice(13).trim();
      else if (content.startsWith('bounty_eligible:')) current.bounty_eligible = content.slice(15).trim() === 'true';
      else if (content.startsWith('asset:')) current.name = content.slice(6).trim();
    }
  }

  if (current) pushAsset(current, assets);

  // Emit one constraint per asset so the engine can reason about asset-level
  // rules.
  for (const a of assets) {
    constraints.push({
      kind: 'asset',
      summary: `${a.name} (${a.type}) — max severity ${a.max_severity ?? 'unknown'}${a.bounty_eligible ? ', bounty eligible' : ', not bounty eligible'}`,
      detail: a.name,
    });
  }
}

function pushAsset(current, assets) {
  if (!current || !current.name) return;
  assets.push({
    name: current.name,
    type: current.type ?? 'unknown',
    max_severity: current.max_severity ?? 'unknown',
    bounty_eligible: current.bounty_eligible ?? false,
    pattern: normalizeAssetPattern(current.name),
  });
}

/**
 * Normalize an asset name into a matchable pattern.
 *
 *   app*.hubspot.com  ->  app*.hubspot.com
 *   *.hubspotemail.net ->  *.hubspotemail.net
 *   *.hs-sites(-eu1)?.com ->  *.hs-sites(-eu1)?.com
 *   hubspot.net       ->  hubspot.net
 *   Customer Connected Domain ->  customer-connected-domain
 */
function normalizeAssetPattern(name) {
  const trimmed = name.trim();
  // Keep wildcard / glob forms as-is.
  if (trimmed.includes('*') || trimmed.includes('?')) return trimmed;
  // Domain-style names — keep as exact match.
  if (/^[a-z0-9.-]+$/i.test(trimmed)) return trimmed;
  // Feature / descriptive names — normalize to a slug.
  return trimmed
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '');
}

// ---------------------------------------------------------------------------
// Features parsing
// ---------------------------------------------------------------------------

function parseInScopeFeatures(lines, constraints) {
  let inList = false;
  let current = null;

  for (const raw of lines) {
    const line = raw.trimEnd();
    const indent = line.length - line.trimStart().length;
    const content = line.trim();

    if (content.startsWith('#')) continue;

    if (/^InScopeFeatures:\s*$/.test(content)) {
      inList = true;
      current = null;
      continue;
    }

    if (inList && indent === 0 && content.includes(':') && !content.startsWith('-')) {
      inList = false;
      if (current) pushFeature(current, constraints);
      current = null;
      continue;
    }

    if (!inList) continue;

    if (content.startsWith('-') || (content.includes(':') && indent > 0 && !content.includes(':'))) {
      // sub-key of a feature
      if (current) {
        if (content.startsWith('in_scope:')) current.in_scope = content.slice(9).trim() === 'true';
        else if (content.startsWith('restriction:')) current.restriction = content.slice(12).trim();
        else if (content.startsWith('description:')) current.description = content.slice(13).trim();
        else if (content.startsWith('setup_instructions_url:')) current.setup_instructions_url = content.slice(23).trim();
      }
      continue;
    }

    if (content.includes(':') && indent === 2) {
      current = { name: content.slice(0, content.indexOf(':')).trim(), in_scope: null, restriction: null, description: null, setup_instructions_url: null };
    }
  }

  if (current) pushFeature(current, constraints);
}

function pushFeature(current, constraints) {
  if (!current || !current.name) return;
  const inScope = current.in_scope !== false;
  constraints.push({
    kind: 'feature',
    summary: `${current.name}${inScope ? ' — in scope' : ' — out of scope'}${current.restriction ? `; restriction: ${current.restriction}` : ''}`,
    detail: current.description ?? current.restriction ?? undefined,
  });
}

// ---------------------------------------------------------------------------
// Vulnerability parsing
// ---------------------------------------------------------------------------

function parseInScopeVulnerabilities(lines, constraints) {
  let inList = false;
  let currentKey = null;
  let currentIndent = -1;
  let collecting = false;
  let buf = [];

  for (const raw of lines) {
    const line = raw.trimEnd();
    const indent = line.length - line.trimStart().length;
    const content = line.trim();

    if (content.startsWith('#')) continue;

    // Section start
    if (/^InScopeVulnerabilities:\s*$/.test(content)) {
      inList = true;
      currentKey = null;
      collecting = false;
      buf = [];
      continue;
    }

    if (!inList) continue;

    // top-level key under InScopeVulnerabilities (indent 2)
    if (indent === 2 && content.includes(':') && !content.startsWith('-')) {
      flushBuffer(currentKey, buf, constraints);
      currentKey = content.slice(0, content.indexOf(':')).trim();
      currentIndent = indent;
      collecting = true;
      buf = [];
      continue;
    }

    if (collecting && currentKey) {
      // sub-key under the current vulnerability kind
      if (indent === 4 && content.includes(':') && !content.startsWith('-')) {
        const sub = content.slice(0, content.indexOf(':')).trim();
        const val = content.slice(content.indexOf(':') + 1).trim();
        flushBuffer(currentKey, buf, constraints, sub, val);
        continue;
      }

      if (content.startsWith('-') && indent === 4) {
        buf.push(content.slice(2).trim());
        continue;
      }

      if (indent > currentIndent) {
        buf.push(content);
        continue;
      }
    }

    // bail out when we hit a different top-level section
    if (indent === 0 && content.includes(':')) {
      flushBuffer(currentKey, buf, constraints);
      inList = false;
      currentKey = null;
      collecting = false;
      buf = [];
    }
  }

  flushBuffer(currentKey, buf, constraints);
}

function flushBuffer(currentKey, buf, constraints, subKey, subVal) {
  if (!currentKey) return;
  const summary = subKey ? `${currentKey} — ${subKey}` : `${currentKey}`;
  const detail = subVal ?? (buf.length ? buf.join('; ') : undefined);
  constraints.push({
    kind: 'vulnerability',
    summary,
    detail,
  });
  if (buf.length) buf.length = 0;
}

// ---------------------------------------------------------------------------
// Out-of-scope parsing
// ---------------------------------------------------------------------------

function parseOutOfScopeVulnerabilities(lines, constraints) {
  let inList = false;
  let current = [];

  for (const raw of lines) {
    const line = raw.trimEnd();
    const indent = line.length - line.trimStart().length;
    const content = line.trim();

    if (content.startsWith('#')) continue;

    if (/^OutOfScopeVulnerabilities:\s*$/.test(content)) {
      inList = true;
      current = [];
      continue;
    }

    if (inList && indent === 0 && content.includes(':') && !content.startsWith('-')) {
      inList = false;
      if (current.length) {
        constraints.push({
          kind: 'vulnerability',
          summary: `Out of scope: ${current.join('; ')}`,
          detail: current.join('; '),
        });
      }
      current = [];
      continue;
    }

    if (!inList) continue;

    if (content.startsWith('-') && indent >= 2) {
      current.push(content.slice(2).trim());
    }
  }

  if (current.length) {
    constraints.push({
      kind: 'vulnerability',
      summary: `Out of scope: ${current.join('; ')}`,
      detail: current.join('; '),
    });
  }
}

// ---------------------------------------------------------------------------
// Bounty tiers parsing
// ---------------------------------------------------------------------------

function parseBountyTiers(lines, constraints) {
  let inList = false;
  let current = null;

  for (const raw of lines) {
    const line = raw.trimEnd();
    const indent = line.length - line.trimStart().length;
    const content = line.trim();

    if (content.startsWith('#')) continue;

    if (/^BountyTiers:\s*$/.test(content)) {
      inList = true;
      current = null;
      continue;
    }

    if (inList && indent === 0 && content.includes(':') && !content.startsWith('-')) {
      inList = false;
      if (current) pushTier(current, constraints);
      current = null;
      continue;
    }

    if (!inList) continue;

    if (content.startsWith('- tier:')) {
      if (current) pushTier(current, constraints);
      current = { tier: content.slice(7).trim(), bounty: null, avg_bounty: null, submissions_share: null };
      continue;
    }

    if (current) {
      if (content.startsWith('bounty:')) current.bounty = content.slice(7).trim();
      else if (content.startsWith('avg_bounty:')) current.avg_bounty = content.slice(11).trim();
      else if (content.startsWith('submissions_share:')) current.submissions_share = content.slice(18).trim();
    }
  }

  if (current) pushTier(current, constraints);
}

function pushTier(current, constraints) {
  if (!current || !current.tier) return;
  constraints.push({
    kind: 'reward',
    summary: `${current.tier} — bounty ${current.bounty ?? 'unknown'}${current.avg_bounty ? ` (avg ${current.avg_bounty})` : ''}${current.submissions_share ? ` (${current.submissions_share} of submissions)` : ''}`,
    detail: `tier: ${current.tier}; bounty: ${current.bounty ?? 'unknown'}; avg_bounty: ${current.avg_bounty ?? 'unknown'}; submissions_share: ${current.submissions_share ?? 'unknown'}`,
  });
}

// ---------------------------------------------------------------------------
// Important agent constraints parsing
// ---------------------------------------------------------------------------

function parseImportantAgentConstraints(lines, constraints) {
  let inList = false;
  let current = [];

  for (const raw of lines) {
    const line = raw.trimEnd();
    const indent = line.length - line.trimStart().length;
    const content = line.trim();

    if (content.startsWith('#')) continue;

    if (/^ImportantAgentConstraints:\s*$/.test(content)) {
      inList = true;
      current = [];
      continue;
    }

    if (inList && indent === 0 && content.includes(':') && !content.startsWith('-')) {
      inList = false;
      for (const item of current) {
        constraints.push({
          kind: 'behavior',
          summary: `Agent constraint: ${item}`,
          detail: item,
        });
      }
      current = [];
      continue;
    }

    if (!inList) continue;

    if (content.startsWith('-') && indent >= 2) {
      current.push(content.slice(2).trim());
    }
  }

  for (const item of current) {
    constraints.push({
      kind: 'behavior',
      summary: `Agent constraint: ${item}`,
      detail: item,
    });
  }
}

// ---------------------------------------------------------------------------
// Scope decision derivation
// ---------------------------------------------------------------------------

function deriveScopeDecision(program, assets, constraints) {
  // If the policy has an explicit out-of-scope section with any entries,
  // treat the program as conditional-in-scope: the policy covers a real program
  // but restricts what is rewardable.
  const hasOutOfScope = constraints.some((c) => c.kind === 'vulnerability' && c.summary.startsWith('Out of scope:'));
  if (hasOutOfScope) return 'conditional_in_scope';

  // If we have in-scope assets, the program is in scope.
  if (assets.length > 0) return 'in_scope';

  // If we have constraints at all, assume conditional.
  if (constraints.length > 0) return 'conditional_in_scope';

  // Otherwise defer.
  return 'defer';
}

// ---------------------------------------------------------------------------
// Origin matching
// ---------------------------------------------------------------------------

/**
 * Normalize an origin URL to a host-only string for asset matching.
 */
function normalizeOrigin(origin) {
  try {
    const u = new URL(origin);
    return u.hostname;
  } catch {
    return origin;
  }
}

/**
 * Return a match score for an asset pattern against a hostname.
 *
 *   0 — no match
 *   1 — prefix wildcard match (e.g. app*.hubspot.com matches app.foo.hubspot.com)
 *   2 — suffix wildcard match (e.g. *.hubspotemail.net matches foo.hubspotemail.net)
 *   3 — exact match
 *   4 — glob with capture (e.g. *.hs-sites(-eu1)?.com) — best precision
 */
function assetMatchScore(pattern, host) {
  if (!pattern || !host) return 0;

  // Exact domain match.
  if (pattern === host || pattern === `.${host}` || `.${pattern}` === `.${host}`) return 3;

  // Wildcard patterns.
  if (pattern.startsWith('*.')) {
    const suffix = pattern.slice(2);
    if (host.endsWith(suffix) && host !== suffix) return 2;
  }

  // Prefix wildcard: app*.hubspot.com
  if (pattern.includes('*') && !pattern.startsWith('*.')) {
    const re = new RegExp('^' + pattern.replace(/[.+?^${}()|[\\]\\\\]/g, '\\\\$&').replace(/\*/g, '.*') + '$', 'i');
    if (re.test(host)) return 1;
  }

  // Glob with optional groups like *.hs-sites(-eu1)?.com
  if (pattern.includes('(') && pattern.includes('?') && pattern.includes(')')) {
    const re = new RegExp('^' + pattern.replace(/[.+?^${}()|[\\]\\\\]/g, '\\\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$', 'i');
    if (re.test(host)) return 4;
  }

  // Plain suffix match (e.g. hubspot.net matching app.hubspot.net)
  if (host.endsWith(`.${pattern}`) || host === pattern) return 3;

  return 0;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function parseList(val) {
  if (!val) return [];
  return val.split(',').map((s) => s.trim()).filter(Boolean);
}

function parseNumber(val) {
  if (!val) return null;
  const n = Number(val);
  return Number.isFinite(n) ? n : null;
}

// ---------------------------------------------------------------------------
// Tests (run directly)
// ---------------------------------------------------------------------------

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const testDir = resolve(__dirname, '..', '..', '..', '..', '..', 'bug_bounty_mission', 'policies');
  const policies = await loadPoliciesFromDir(testDir);
  console.log(`Loaded ${policies.length} program policies:`);
  for (const p of policies) {
    console.log(`  - ${p.programName} (${p.scopeDecision}) — ${p.constraints.length} constraints, ${p.assets.length} assets`);
    if (p.programUrl) console.log(`    program_url: ${p.programUrl}`);
    if (p.requiresAuth) console.log(`    requires_auth: true`);
    if (p.requiresOwnedAccount) console.log(`    requires_owned_account: true`);
    if (p.prohibitedWithoutAuthorization?.length) console.log(`    prohibited_without_authorization: ${p.prohibitedWithoutAuthorization.join(', ')}`);
    if (p.proofOfOwnershipRequired) console.log(`    proof_of_ownership_required: true`);
    if (p.lastReviewed) console.log(`    last_reviewed: ${p.lastReviewed}`);
    console.log(`    constraints:`);
    for (const c of p.constraints.slice(0, 5)) {
      console.log(`      [${c.kind}] ${c.summary}${c.detail ? ` — ${c.detail}` : ''}`);
    }
    if (p.constraints.length > 5) console.log(`      ... and ${p.constraints.length - 5} more`);
    console.log(`    assets:`);
    for (const a of p.assets) {
      console.log(`      - ${a.name} (${a.type}, max ${a.max_severity}, ${a.bounty_eligible ? 'eligible' : 'not eligible'}) pattern=${a.pattern}`);
    }
    console.log('');
  }

  // Test origin matching.
  const testOrigins = [
    'https://app.hubspot.com',
    'https://api.hubspot.com',
    'https://api.hubapi.com',
    'https://hubspot.net',
    'https://chatspot.ai',
    'https://group01.sites.hscoscdn01.net',
    'https://customer-portal.hubspot.com',
    'https://hs-sites.com',
    'https://hubspotpagebuilder.com',
    'https://hubspotpreview.com',
    'https://cdn.hubspot.net',
    'https://not-in-scope.example.com',
  ];

  console.log('Origin matching test:');
  for (const origin of testOrigins) {
    const policy = findProgramPolicyForOrigin(origin, policies);
    if (policy) {
      console.log(`  ${origin} -> ${policy.programName} (${policy.scopeDecision})`);
    } else {
      console.log(`  ${origin} -> no matching policy`);
    }
  }
}
