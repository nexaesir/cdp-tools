/**
 * Secrets redaction — dotenv map replaces matches with bracketed REDACTED
 * name tokens in text plus structuredContent carrying the same payload; audit
 * trail keeps digests only.
 *
 * Borrowed with attribution from playwright-mcp --secrets dotenv redaction,
 * adapted to fail-closed: redaction in both channels, digests only in audit.
 */

import { createHash } from 'node:crypto';
import { readFile, access, constants } from 'node:fs/promises';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { SecretsRedactionResult } from './types.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

/** Secret entry from dotenv. */
interface SecretEntry {
  readonly name: string;
  readonly value: string;
  readonly pattern: RegExp;
}

/** Secrets manager for redaction. */
export class SecretsManager {
  private secrets: SecretEntry[] = [];
  private redactionToken: string = '[REDACTED]';
  private enabled: boolean = true;
  private loaded: boolean = false;

  constructor(redactionToken?: string) {
    if (redactionToken) this.redactionToken = redactionToken;
  }

  /** Load secrets from dotenv file. */
  async loadFromDotenv(path: string): Promise<{ loaded: number; errors: string[] }> {
    const errors: string[] = [];
    try {
      await access(path, constants.R_OK);
    } catch {
      errors.push(`Dotenv file not readable: ${path}`);
      return { loaded: 0, errors };
    }

    const content = await readFile(path, 'utf8');
    const lines = content.split('\n');
    let loaded = 0;

    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;

      const eqIndex = trimmed.indexOf('=');
      if (eqIndex === -1) {
        errors.push(`Invalid line (no =): ${trimmed}`);
        continue;
      }

      const name = trimmed.slice(0, eqIndex).trim();
      let value = trimmed.slice(eqIndex + 1).trim();

      // Remove surrounding quotes
      if ((value.startsWith('"') && value.endsWith('"')) ||
          (value.startsWith("'") && value.endsWith("'"))) {
        value = value.slice(1, -1);
      }

      if (!name || !value) {
        errors.push(`Empty name or value: ${trimmed}`);
        continue;
      }

      // Create regex pattern for the secret value (escape for regex)
      const escaped = value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const pattern = new RegExp(escaped, 'g');

      this.secrets.push({ name, value, pattern });
      loaded++;
    }

    this.loaded = true;
    return { loaded, errors };
  }

  /** Add a secret programmatically. */
  addSecret(name: string, value: string): void {
    const escaped = value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const pattern = new RegExp(escaped, 'g');
    this.secrets.push({ name, value, pattern });
  }

  /** Enable/disable redaction. */
  setEnabled(enabled: boolean): void {
    this.enabled = enabled;
  }

  /** Check if secrets are loaded. */
  isLoaded(): boolean {
    return this.loaded;
  }

  /** Get count of loaded secrets. */
  getSecretCount(): number {
    return this.secrets.length;
  }

  /** Redact secrets in text and structured content. */
  redact(text: string, structuredContent?: unknown): SecretsRedactionResult {
    if (!this.enabled || this.secrets.length === 0) {
      return {
        text,
        structuredContent: structuredContent ?? text,
        redactedCount: 0,
        digests: [],
      };
    }

    let redactedText = text;
    const digests: string[] = [];
    let redactedCount = 0;

    // Redact in text
    for (const secret of this.secrets) {
      const matches = redactedText.match(secret.pattern);
      if (matches) {
        redactedCount += matches.length;
        redactedText = redactedText.replace(secret.pattern, `${this.redactionToken}:${secret.name}`);
        // Compute digest of the secret value for audit
        digests.push(createHash('sha256').update(secret.value).digest('hex').slice(0, 16));
      }
    }

    // Redact in structured content (deep clone and redact strings)
    const redactedStructured = this.redactObject(structuredContent ?? text);

    return {
      text: redactedText,
      structuredContent: redactedStructured,
      redactedCount,
      digests: [...new Set(digests)], // unique digests
    };
  }

  /** Recursively redact strings in an object. */
  private redactObject(obj: unknown): unknown {
    if (obj === null || obj === undefined) return obj;

    if (typeof obj === 'string') {
      let result = obj;
      for (const secret of this.secrets) {
        result = result.replace(secret.pattern, `${this.redactionToken}:${secret.name}`);
      }
      return result;
    }

    if (Array.isArray(obj)) {
      return obj.map((item) => this.redactObject(item));
    }

    if (typeof obj === 'object') {
      const result: Record<string, unknown> = {};
      for (const [key, value] of Object.entries(obj as Record<string, unknown>)) {
        result[key] = this.redactObject(value);
      }
      return result;
    }

    return obj;
  }

  /** Create a redaction function for use in tool handlers. */
  createRedactor(): (text: string, structuredContent?: unknown) => SecretsRedactionResult {
    return (text, structuredContent) => this.redact(text, structuredContent);
  }

  /** Clear all secrets (for testing/reload). */
  clear(): void {
    this.secrets = [];
    this.loaded = false;
  }
}

/** Create a secrets manager from policy config. */
export async function createSecretsManager(
  dotenvPath: string,
  redactionToken: string = '[REDACTED]'
): Promise<SecretsManager> {
  const manager = new SecretsManager(redactionToken);
  await manager.loadFromDotenv(resolve(dotenvPath));
  return manager;
}

/** Default secrets manager (no-op if no dotenv). */
export function createNoopSecretsManager(): SecretsManager {
  const manager = new SecretsManager();
  manager.setEnabled(false);
  return manager;
}

/** Redact a single string with a simple token replacement. */
export function simpleRedact(text: string, secrets: Record<string, string>, token = '[REDACTED]'): string {
  let result = text;
  for (const [name, value] of Object.entries(secrets)) {
    const escaped = value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const pattern = new RegExp(escaped, 'g');
    result = result.replace(pattern, `${token}:${name}`);
  }
  return result;
}

/** Compute digest for audit trail. */
export function computeSecretDigest(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}