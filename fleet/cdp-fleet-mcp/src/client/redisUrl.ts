/**
 * Resolve the Redis endpoint from the environment.
 *
 * Credentials come from `CDP_REDIS_URL` / `REDIS_URL` / `REDISPASS` and are
 * never hardcoded. The order matters: an explicit CDP_ override wins, then the
 * standard REDIS_URL, then a password-only form, then a bare localhost default
 * for a server with no auth.
 *
 * The returned URL is logged only in its redacted form by the status tool; the
 * password never reaches a transcript.
 */
export function resolveRedisUrl(): string {
  const explicit = process.env.CDP_REDIS_URL;
  if (explicit) return explicit;

  const url = process.env.REDIS_URL;
  if (url) return url;

  const pass = process.env.REDISPASS;
  if (pass) return `redis://:${encodeURIComponent(pass)}@127.0.0.1:6379/0`;

  return 'redis://127.0.0.1:6379';
}

/** Same endpoint with the password replaced, safe to print. */
export function redactRedisUrl(raw: string): string {
  return raw.replace(/\/\/([^:@/]+):[^@]*@/, '//$1:***@');
}
