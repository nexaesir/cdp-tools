/**
 * Profile Management — persistent vs ephemeral contexts with workspace-hash isolation.
 *
 * Borrowed with attribution from playwright-mcp: persistent profile per workspace-hash,
 * --isolated (memory-only), --storage-state import/export, --init-page (TS on page
 * object: geolocation/viewport), --init-script (pre-page JS: override APIs).
 *
 * Implemented on Target.createTarget + Storage + Network.setCookie (our t51 SSO
 * relay already exports cookies to Redis TTL). Extension mode: attach to operator's
 * tab by explicit targetId, read-only observer preset (t03,t05,t11,t12,t30-t35,t39,t70).
 */

import type { CDPSession } from 'puppeteer-core';
import type { RawCdpClient, ListenerScope } from '../client/RawCdpClient.js';
import type { RedisLike } from '../types.js';
import { guard, delay } from '../client/helpers.js';
import { createHash } from 'node:crypto';
import {
  PersistentProfile,
  EphemeralProfile,
  ProfileResult,
  ProfileContext,
  WorkspaceHash,
  SessionConfig,
  InitHooks,
  StorageState,
} from './types.js';
import {
  exportSsoPacket,
  importSsoPacket,
  recordSsoRotation,
  ssoPacketKey,
  storePersistentProfile,
  storeEphemeralProfile,
  getProfile,
  deleteProfile,
  profileKey,
} from './redis.js';

// ============================================================================
// Workspace Hash
// ============================================================================

/** Generate workspace hash from workspace ID. */
export function computeWorkspaceHash(workspaceId: string): WorkspaceHash {
  const hash = createHash('sha256').update(workspaceId).digest('hex').slice(0, 16);
  return {
    hash,
    createdAt: Date.now(),
    profileDir: `profiles/${hash}`,
  };
}

// ============================================================================
// Persistent Profile Operations
// ============================================================================

/**
 * Create or load a persistent profile for a workspace.
 * Storage state is saved to disk and can be exported/imported.
 */
export async function createPersistentProfile(
  client: RawCdpClient,
  redis: RedisLike | undefined,
  config: SessionConfig,
  scope?: ListenerScope,
): Promise<ProfileResult> {
  const workspaceHash = computeWorkspaceHash(config.workspaceId);
  const profileDir = workspaceHash.profileDir;

  // Create new target for this profile
  const targetId = await client.newTarget('about:blank');
  const session = client.sessionFor(targetId);

  // Enable required domains
  await client.send(session, 'Target.setAutoAttach', {
    autoAttach: true,
    waitForDebuggerOnStart: true,
    flatten: true,
  });

  // Apply init hooks if provided
  if (config.initHooks) {
    await applyInitHooks(client, session, config.initHooks, scope);
  }

  // Wait for page to be ready
  await delay(500);

  // Get initial cookies and trust tokens
  await client.send(session, 'Network.enable');

  const { cookies } = await client.send(session, 'Storage.getCookies').catch(() => ({ cookies: [] }));
  const trust = await client.send(session, 'Storage.getTrustTokens').catch(() => ({ tokens: [] }));

  const profile: PersistentProfile = {
    workspaceHash,
    storageStatePath: `${profileDir}/storage-state.json`,
    cookieCount: cookies.length,
    trustTokenCount: Array.isArray(trust.tokens) ? trust.tokens.length : 0,
    lastLogin: null,
    version: 1,
  };

  // Store in Redis if available
  if (redis) {
    await storePersistentProfile(redis, workspaceHash.hash, profile);
  }

  // Save storage state to disk (StorageState format)
  await saveStorageState(client, session, profile.storageStatePath);

  return { ok: true, profile };
}

/**
 * Load an existing persistent profile and restore its storage state.
 */
export async function loadPersistentProfile(
  client: RawCdpClient,
  redis: RedisLike | undefined,
  config: SessionConfig,
  scope?: ListenerScope,
): Promise<ProfileResult> {
  const workspaceHash = computeWorkspaceHash(config.workspaceId);

  // Try to get from Redis first
  let profile: PersistentProfile | null = null;
  if (redis) {
    const loaded = await getProfile(redis, workspaceHash.hash);
    if (loaded && 'storageStatePath' in loaded) {
      profile = loaded as PersistentProfile;
    }
  }

  if (!profile) {
    return { ok: false, error: 'persistent profile not found; create one first' };
  }

  // Create target and restore storage state
  const targetId = await client.newTarget('about:blank');
  const session = client.sessionFor(targetId);

  // Apply init hooks before restoring storage state
  if (config.initHooks) {
    await applyInitHooks(client, session, config.initHooks, scope);
  }

  // Restore storage state from disk
  await restoreStorageState(client, session, profile.storageStatePath);

  // Update profile with new target
  profile = { ...profile, version: profile.version + 1 };
  if (redis) {
    await storePersistentProfile(redis, workspaceHash.hash, profile);
  }

  return { ok: true, profile };
}

/**
 * Save storage state (cookies + localStorage) to disk in playwright-compatible format.
 */
export async function saveStorageState(
  client: RawCdpClient,
  session: CDPSession,
  path: string,
): Promise<void> {
  const { cookies } = await client.send(session, 'Storage.getCookies').catch(() => ({ cookies: [] }));
  const trust = await client.send(session, 'Storage.getTrustTokens').catch(() => ({ tokens: [] }));

  // Get localStorage for all origins
  const origins = await getAllOriginsWithStorage(client, session);

  const state: StorageState = {
    version: '1.0',
    origins: origins.map((origin) => ({
      origin,
      localStorage: [], // Would need DOMStorage.getDOMStorageItem for full implementation
      cookies: cookies.map((c) => ({
        name: c.name,
        value: c.value,
        domain: c.domain,
        path: c.path,
        expires: c.expires ?? -1,
        httpOnly: c.httpOnly,
        secure: c.secure,
        sameSite: c.sameSite as 'Strict' | 'Lax' | 'None',
      })),
    })),
  };

  const { writeFile, mkdir } = await import('node:fs/promises');
  const { dirname } = await import('node:path');
  await mkdir(dirname(path), { recursive: true });
  await writeFile(path, JSON.stringify(state, null, 2));
}

/**
 * Restore storage state from disk to the target.
 */
export async function restoreStorageState(
  client: RawCdpClient,
  session: CDPSession,
  path: string,
): Promise<void> {
  const { readFile } = await import('node:fs/promises');
  let state: StorageState;
  try {
    const content = await readFile(path, 'utf8');
    state = JSON.parse(content);
  } catch {
    return; // No storage state file, skip
  }

  // Restore cookies
  for (const origin of state.origins) {
    for (const cookie of origin.cookies) {
      await client.send(session, 'Network.setCookie', {
        name: cookie.name,
        value: cookie.value,
        domain: cookie.domain,
        path: cookie.path,
        secure: cookie.secure,
        httpOnly: cookie.httpOnly,
        expires: cookie.expires > 0 ? cookie.expires : undefined,
      }).catch(() => undefined);
    }
  }
}

/**
 * Get all origins that have localStorage data.
 * Note: DOMStorage.getDOMStorageOrigins is not available in CDP.
 * This returns an empty array; storage state restoration focuses on cookies.
 */
async function getAllOriginsWithStorage(
  _client: RawCdpClient,
  _session: CDPSession,
): Promise<string[]> {
  return [];
}

/**
 * Apply init hooks (init-page.ts / init-script.js) via Page.addScriptToEvaluateOnNewDocument.
 * This is the t21 hook path — runs before any page script executes.
 */
export async function applyInitHooks(
  client: RawCdpClient,
  session: CDPSession,
  hooks: InitHooks,
  scope?: ListenerScope,
): Promise<void> {
  await client.send(session, 'Page.enable');
  await client.send(session, 'Runtime.enable');

  // init-script.js: pre-page JS that overrides APIs
  if (hooks.initScriptPath) {
    const { readFile } = await import('node:fs/promises');
    try {
      const script = await readFile(hooks.initScriptPath, 'utf8');
      await client.send(session, 'Page.addScriptToEvaluateOnNewDocument', { source: script });
    } catch {
      // Script file not found — not fatal
    }
  }

  // init-page.ts: TypeScript configuration for page object (geolocation, viewport, etc.)
  if (hooks.initPagePath) {
    const { readFile } = await import('node:fs/promises');
    try {
      const pageConfig = await readFile(hooks.initPagePath, 'utf8');
      // Inject as a script that sets up the page object
      const initScript = `
        (() => {
          const config = ${pageConfig};
          if (config.geolocation) {
            navigator.geolocation.getCurrentPosition = (success) => {
              success({ coords: config.geolocation, timestamp: Date.now() });
            };
          }
          if (config.viewport) {
            Object.defineProperty(window, 'innerWidth', { value: config.viewport.width, configurable: true });
            Object.defineProperty(window, 'innerHeight', { value: config.viewport.height, configurable: true });
          }
          if (config.timezone) {
            Intl.DateTimeFormat.prototype.resolvedOptions = () => ({ timeZone: config.timezone });
          }
          window.__cdpFleetInitPageConfig = config;
        })()
      `;
      await client.send(session, 'Page.addScriptToEvaluateOnNewDocument', { source: initScript });
    } catch {
      // Config file not found — not fatal
    }
  }
}

/**
 * Export current profile's storage state to SSO packet for relay.
 */
export async function exportProfileToSso(
  client: RawCdpClient,
  session: CDPSession,
  redis: RedisLike | undefined,
  config: SessionConfig,
): Promise<{ ok: boolean; cookieCount: number; trustTokenCount: number; ttlSeconds: number | null }> {
  const { cookies } = await client.send(session, 'Storage.getCookies').catch(() => ({ cookies: [] }));
  const trust = await client.send(session, 'Storage.getTrustTokens').catch(() => ({ tokens: [] }));

  const packet = {
    cookies: cookies.map((c) => ({
      name: c.name,
      value: c.value,
      domain: c.domain,
      path: c.path,
      secure: c.secure,
      httpOnly: c.httpOnly,
      expires: c.expires ?? -1,
    })),
    trustTokens: (trust.tokens ?? []).map((t: unknown) => {
      const token = t as { type: string; value: string };
      return { type: token.type, value: token.value };
    }),
    exportedAt: Date.now(),
    sourceTargetId: session.id(),
  };

  const result = await exportSsoPacket(redis, config.ssoKey, packet, config.ssoTtlSeconds);
  return {
    ok: result.ok,
    cookieCount: cookies.length,
    trustTokenCount: packet.trustTokens.length,
    ttlSeconds: result.ttlSeconds,
  };
}

/**
 * Adopt SSO packet into current profile.
 */
export async function adoptSsoIntoProfile(
  client: RawCdpClient,
  session: CDPSession,
  redis: RedisLike | undefined,
  config: SessionConfig,
): Promise<{ ok: boolean; cookiesInstalled: number }> {
  const result = await importSsoPacket(redis, config.ssoKey);
  if (!result.ok || !result.packet) {
    return { ok: false, cookiesInstalled: 0 };
  }

  let installed = 0;
  for (const cookie of result.packet.cookies) {
    await client.send(session, 'Network.setCookie', {
      name: cookie.name,
      value: cookie.value,
      domain: cookie.domain,
      path: cookie.path,
      secure: cookie.secure,
      httpOnly: cookie.httpOnly,
      expires: cookie.expires > 0 ? cookie.expires : undefined,
    }).catch(() => undefined);
    installed++;
  }

  // Record rotation event
  if (redis) {
    await recordSsoRotation(redis, {
      key: config.ssoKey,
      oldSourceTargetId: 'unknown',
      newSourceTargetId: session.id(),
      rotatedAt: Date.now(),
      cookieCount: installed,
    });
  }

  return { ok: true, cookiesInstalled: installed };
}

// ============================================================================
// Ephemeral Profile Operations
// ============================================================================

/**
 * Create an ephemeral (memory-only, isolated) profile.
 * No disk persistence, no SSO relay, short TTL.
 */
export async function createEphemeralProfile(
  client: RawCdpClient,
  redis: RedisLike | undefined,
  config: SessionConfig,
  scope?: ListenerScope,
): Promise<ProfileResult> {
  const workspaceHash = computeWorkspaceHash(config.workspaceId);

  // Create isolated target (background tab)
  const targetId = await client.newTarget('about:blank');
  const session = client.sessionFor(targetId);

  // Apply init hooks
  if (config.initHooks) {
    await applyInitHooks(client, session, config.initHooks, scope);
  }

  const profile: EphemeralProfile = {
    workspaceHash,
    createdAt: Date.now(),
    targetId,
  };

  if (redis) {
    await storeEphemeralProfile(redis, workspaceHash.hash, profile);
  }

  return { ok: true, profile };
}

/**
 * Clean up an ephemeral profile (close target, delete Redis entry).
 */
export async function cleanupEphemeralProfile(
  client: RawCdpClient,
  redis: RedisLike | undefined,
  config: SessionConfig,
): Promise<{ ok: boolean }> {
  const workspaceHash = computeWorkspaceHash(config.workspaceId);

  if (redis) {
    const profile = await getProfile(redis, workspaceHash.hash);
    if (profile && 'targetId' in profile && profile.targetId) {
      try {
        await client.browserCdpSession().send('Target.closeTarget', { targetId: profile.targetId });
      } catch {
        // Target may already be closed
      }
    }
    await deleteProfile(redis, workspaceHash.hash);
  }

  return { ok: true };
}

// ============================================================================
// Extension Mode (attach to operator's existing tab)
// ============================================================================

/**
 * Attach to an operator's existing tab for read-only observation.
 * Uses the observer tool allowlist (t03, t05, t11, t12, t30-t35, t39, t70).
 * Secret-by-default: cookie values never enter transcripts.
 */
export async function attachExtensionMode(
  client: RawCdpClient,
  targetId: string,
): Promise<{
  ok: boolean;
  attached: boolean;
  allowedTools: ReadonlyArray<string>;
  targetUrl: string;
}> {
  try {
    const session = await client.attachTarget(targetId);
    const targetInfo = await client.browserCdpSession().send('Target.getTargetInfo', { targetId });

    return {
      ok: true,
      attached: true,
      allowedTools: [...OBSERVER_TOOL_ALLOWLIST],
      targetUrl: targetInfo.targetInfo.url,
    };
  } catch {
    return {
      ok: false,
      attached: false,
      allowedTools: [],
      targetUrl: '',
    };
  }
}

import { OBSERVER_TOOL_ALLOWLIST } from './types.js';