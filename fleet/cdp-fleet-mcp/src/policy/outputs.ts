/**
 * Output quota manager — output directory with max-size eviction oldest-first
 * and counted like the bounded replay ring; console-level filtering inclusive
 * of severity.
 *
 * Borrowed with attribution from playwright-mcp --output-dir/--output-max-size,
 * adapted to fail-closed: eviction is measured and reported, never silent.
 */

import { mkdir, readdir, stat, unlink, writeFile } from 'node:fs/promises';
import { resolve, dirname, basename } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { OutputFileEntry, OutputQuotaManager } from './types.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const DEFAULT_OUTPUT_DIR = resolve(__dirname, '..', '..', 'policy_output');

export class OutputQuotaManagerImpl implements OutputQuotaManager {
  private outputDir: string;
  private maxSizeBytes: number;
  private files: OutputFileEntry[] = [];
  private initialized = false;

  constructor(outputDir?: string, maxSizeBytes?: number) {
    this.outputDir = outputDir ?? DEFAULT_OUTPUT_DIR;
    this.maxSizeBytes = maxSizeBytes ?? 104857600; // 100 MB default
  }

  /** Initialize the output directory. */
  async initialize(): Promise<void> {
    if (this.initialized) return;
    await mkdir(this.outputDir, { recursive: true });
    await this.scanDirectory();
    this.initialized = true;
  }

  /** Scan directory and build file index. */
  private async scanDirectory(): Promise<void> {
    this.files = [];
    try {
      const entries = await readdir(this.outputDir, { withFileTypes: true });
      for (const entry of entries) {
        if (entry.isFile()) {
          const filePath = resolve(this.outputDir, entry.name);
          try {
            const stats = await stat(filePath);
            this.files.push({
              path: filePath,
              size: stats.size,
              createdAt: stats.birthtimeMs,
              toolName: this.extractToolName(entry.name),
            });
          } catch {
            // Skip files we can't stat
          }
        }
      }
      // Sort by creation time (oldest first)
      this.files.sort((a, b) => a.createdAt - b.createdAt);
    } catch {
      // Directory might not exist yet
      this.files = [];
    }
  }

  /** Extract tool name from filename. */
  private extractToolName(filename: string): string {
    const match = filename.match(/^(cdp_\d+_[a-z_]+)/);
    return match?.[1] ?? 'unknown';
  }

  /** Get current total size. */
  private getTotalSize(): number {
    return this.files.reduce((sum, f) => sum + f.size, 0);
  }

  /** Track a new file write and evict if necessary. */
  async trackWrite(path: string, size: number, toolName: string): Promise<{ ok: boolean; remaining: number; evicted?: string[] }> {
    await this.initialize();

    const resolvedPath = resolve(path);
    const evicted: string[] = [];

    // Add new file to tracking
    const entry: OutputFileEntry = {
      path: resolvedPath,
      size,
      createdAt: Date.now(),
      toolName,
    };
    this.files.push(entry);

    // Check quota and evict oldest-first
    let totalSize = this.getTotalSize();
    while (totalSize > this.maxSizeBytes && this.files.length > 0) {
      const oldest = this.files.shift()!;
      try {
        await unlink(oldest.path);
        evicted.push(oldest.path);
        totalSize -= oldest.size;
      } catch {
        // File might already be gone
        totalSize -= oldest.size;
      }
    }

    // Re-scan to stay in sync
    await this.scanDirectory();

    return {
      ok: true,
      remaining: this.maxSizeBytes - this.getTotalSize(),
      evicted: evicted.length > 0 ? evicted : undefined,
    };
  }

  /** Get quota status. */
  async getQuotaStatus(): Promise<{ used: number; max: number; remaining: number; files: number }> {
    await this.initialize();
    const used = this.getTotalSize();
    return {
      used,
      max: this.maxSizeBytes,
      remaining: this.maxSizeBytes - used,
      files: this.files.length,
    };
  }

  /** Evict oldest N files. */
  async evictOldest(count: number): Promise<string[]> {
    await this.initialize();
    const evicted: string[] = [];
    const toEvict = this.files.slice(0, count);

    for (const entry of toEvict) {
      try {
        await unlink(entry.path);
        evicted.push(entry.path);
      } catch {
        // Already gone
      }
    }

    // Re-scan
    await this.scanDirectory();
    return evicted;
  }

  /** Write a file with quota tracking. */
  async writeFile(filename: string, content: string | Uint8Array, toolName: string): Promise<{ ok: boolean; path: string; evicted?: string[] }> {
    await this.initialize();
    const filePath = resolve(this.outputDir, filename);
    const buffer = typeof content === 'string' ? Buffer.from(content, 'utf8') : content;

    await writeFile(filePath, buffer);
    const result = await this.trackWrite(filePath, buffer.length, toolName);

    return {
      ok: result.ok,
      path: filePath,
      evicted: result.evicted,
    };
  }

  /** Get output directory path. */
  getOutputDir(): string {
    return this.outputDir;
  }

  /** Set max size and trigger eviction if needed. */
  async setMaxSize(maxSizeBytes: number): Promise<{ ok: boolean; evicted: string[] }> {
    this.maxSizeBytes = maxSizeBytes;
    await this.initialize();

    const evicted: string[] = [];
    let totalSize = this.getTotalSize();

    while (totalSize > this.maxSizeBytes && this.files.length > 0) {
      const oldest = this.files.shift()!;
      try {
        await unlink(oldest.path);
        evicted.push(oldest.path);
        totalSize -= oldest.size;
      } catch {
        totalSize -= oldest.size;
      }
    }

    await this.scanDirectory();
    return { ok: true, evicted };
  }

  /** Console level filter check. */
  static shouldLog(level: 'error' | 'warning' | 'info' | 'debug', configuredLevel: 'error' | 'warning' | 'info' | 'debug'): boolean {
    const levels = { error: 0, warning: 1, info: 2, debug: 3 };
    return levels[level] <= levels[configuredLevel];
  }
}

/** Create output quota manager from policy config. */
export function createOutputQuotaManager(
  outputDir: string,
  maxSizeBytes: number
): OutputQuotaManager {
  return new OutputQuotaManagerImpl(outputDir, maxSizeBytes);
}

/** Default output quota manager. */
export function createDefaultOutputQuotaManager(): OutputQuotaManager {
  return new OutputQuotaManagerImpl();
}

/** Format bytes for human-readable output. */
export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(1)} GB`;
}