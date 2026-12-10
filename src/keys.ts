// SPDX-FileCopyrightText: 2026 Barret Nobel
// SPDX-License-Identifier: MIT

import { DEFAULTS } from './constants.js';
import { WagError } from './errors.js';
import type { JWK, JSONWebKeySet, WagRegistration } from './types.js';

export interface KeyResolverOptions {
  fetch: typeof fetch;
  ttlMs: number;
  minRefreshMs: number;
  timeoutMs: number;
  allowLocalhostHttp: boolean;
}

interface Entry {
  keys: JWK[];
  fetchedAt: number;
  lastAttempt: number;
  lastError?: string;
}

const NEVER = Number.NEGATIVE_INFINITY;

export function isAllowedUrl(value: string, allowLocalhostHttp: boolean): boolean {
  let u: URL;
  try {
    u = new URL(value);
  } catch {
    return false;
  }
  if (u.search || u.hash || u.username || u.password) return false;
  if (u.protocol === 'https:') return true;
  return allowLocalhostHttp && u.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
}

/**
 * Resolves issuer signing keys. Called only after an issuer registration matched, and only ever
 * with locations taken from the registration (or from the registered issuer's own discovery
 * document). Header parameters of the assertion (jku, x5u, jwk, x5c) are never consulted.
 */
export class KeyResolver {
  private readonly cache = new Map<string, Entry>();
  private readonly inflight = new Map<string, Promise<Entry>>();

  constructor(private readonly opts: KeyResolverOptions) {}

  async getKey(reg: WagRegistration, kid: string, nowMs: number): Promise<JWK> {
    const source = reg.keys ?? { type: 'discovery' as const };
    if (source.type === 'jwks') {
      const hit = findKey(source.jwks.keys, kid);
      if (!hit) throw new WagError('WAG_KID_UNKNOWN', `kid ${kid} not in inline JWKS`);
      return hit;
    }

    const ck = `${reg.id}\u0000${source.type}\u0000${source.type === 'jwks_uri' ? source.uri : reg.issuer}`;
    const entry = this.cache.get(ck);
    if (!entry) return this.mustFind(await this.refresh(ck, reg, nowMs), kid);

    const hit = findKey(entry.keys, kid);
    const stale = nowMs - entry.fetchedAt >= this.opts.ttlMs;
    if (hit && !stale) return hit;

    // Unknown kid or expired TTL: refresh, but never more often than the rate limit allows.
    if (nowMs - entry.lastAttempt < this.opts.minRefreshMs) {
      if (hit) return hit;
      if (entry.lastError) throw new WagError('WAG_KEYS_UNAVAILABLE', entry.lastError);
      throw new WagError('WAG_KID_UNKNOWN', `kid ${kid} unknown (refresh rate limited)`);
    }
    try {
      return this.mustFind(await this.refresh(ck, reg, nowMs), kid);
    } catch (err) {
      if (hit && err instanceof WagError && err.code === 'WAG_KEYS_UNAVAILABLE') return hit; // stale-if-error
      throw err;
    }
  }

  private mustFind(entry: Entry, kid: string): JWK {
    const hit = findKey(entry.keys, kid);
    if (!hit) throw new WagError('WAG_KID_UNKNOWN', `kid ${kid} unknown after refresh`);
    return hit;
  }

  private refresh(ck: string, reg: WagRegistration, nowMs: number): Promise<Entry> {
    const running = this.inflight.get(ck);
    if (running) return running;
    const p = this.doRefresh(ck, reg, nowMs).finally(() => this.inflight.delete(ck));
    this.inflight.set(ck, p);
    return p;
  }

  private async doRefresh(ck: string, reg: WagRegistration, nowMs: number): Promise<Entry> {
    const previous = this.cache.get(ck);
    try {
      const uri = await this.jwksUri(reg);
      const jwks = (await this.fetchJson(uri)) as Partial<JSONWebKeySet>;
      if (!jwks || !Array.isArray(jwks.keys)) throw new Error('JWKS has no keys array');
      const entry: Entry = { keys: jwks.keys as JWK[], fetchedAt: nowMs, lastAttempt: nowMs };
      this.cache.set(ck, entry);
      return entry;
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      const failed: Entry = previous
        ? { ...previous, lastAttempt: nowMs, lastError: message }
        : { keys: [], fetchedAt: NEVER, lastAttempt: nowMs, lastError: message };
      this.cache.set(ck, failed);
      throw new WagError('WAG_KEYS_UNAVAILABLE', message);
    }
  }

  private async jwksUri(reg: WagRegistration): Promise<string> {
    const source = reg.keys ?? { type: 'discovery' as const };
    if (source.type === 'jwks_uri') return this.checkUrl(source.uri);
    if (source.type !== 'discovery') throw new Error('inline JWKS has no URI');
    const doc = (await this.fetchJson(
      this.checkUrl(`${reg.issuer.replace(/\/$/, '')}/.well-known/openid-configuration`),
    )) as { issuer?: unknown; jwks_uri?: unknown };
    if (doc.issuer !== reg.issuer) throw new Error('discovery issuer does not equal the registered issuer');
    if (typeof doc.jwks_uri !== 'string') throw new Error('discovery document has no jwks_uri');
    return this.checkUrl(doc.jwks_uri);
  }

  private checkUrl(url: string): string {
    if (!isAllowedUrl(url, this.opts.allowLocalhostHttp)) throw new Error(`refusing key URL ${url}`);
    return url;
  }

  private async fetchJson(url: string): Promise<unknown> {
    const res = await this.opts.fetch(url, {
      headers: { accept: 'application/json' },
      redirect: 'error',
      signal: AbortSignal.timeout(this.opts.timeoutMs),
    });
    if (!res.ok) throw new Error(`GET ${url} returned ${res.status}`);
    const text = await res.text();
    if (text.length > DEFAULTS.maxJwksBytes) throw new Error(`response from ${url} is too large`);
    return JSON.parse(text);
  }
}

function findKey(keys: JWK[], kid: string): JWK | undefined {
  const matches = keys.filter((k) => k.kid === kid);
  // A duplicated kid is ambiguous: refuse rather than guess.
  return matches.length === 1 ? matches[0] : undefined;
}
