// SPDX-FileCopyrightText: 2026 Barret Nobel
// SPDX-License-Identifier: MIT

import type { ReplayStore } from './types.js';

/**
 * In-process replay store with TTL. Fine for a single instance. For several instances use a
 * shared store (see the README for a Redis `SET key 1 NX EX ttl` implementation).
 */
export class MemoryReplayStore implements ReplayStore {
  private readonly seen = new Map<string, number>();
  private readonly now: () => number;
  private readonly maxEntries: number;
  private lastSweep = 0;

  constructor(opts: { now?: () => number; maxEntries?: number } = {}) {
    this.now = opts.now ?? Date.now;
    this.maxEntries = opts.maxEntries ?? 100_000;
  }

  add(key: string, ttlSeconds: number): boolean {
    const now = this.now();
    const expiry = this.seen.get(key);
    if (expiry !== undefined && expiry > now) return false;
    if (this.seen.size >= this.maxEntries && now - this.lastSweep >= 1000) this.sweep(now);
    if (this.seen.size >= this.maxEntries) {
      // Still full of live entries: drop the oldest insertion rather than grow without bound.
      const oldest = this.seen.keys().next().value;
      if (oldest !== undefined) this.seen.delete(oldest);
    }
    this.seen.set(key, now + ttlSeconds * 1000);
    return true;
  }

  get size(): number {
    return this.seen.size;
  }

  private sweep(now: number): void {
    this.lastSweep = now;
    for (const [k, exp] of this.seen) if (exp <= now) this.seen.delete(k);
  }
}
