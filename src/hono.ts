// SPDX-FileCopyrightText: 2026 Barret Nobel
// SPDX-License-Identifier: MIT

import type { WagVerifier } from './types.js';

/** Minimal structural type so this adapter needs no import of `hono`. */
interface HonoLikeContext {
  req: { raw: Request };
}

/**
 * Hono handler for the token endpoint.
 *
 * ```ts
 * app.post('/token', wagTokenEndpoint(verifier));
 * ```
 */
export function wagTokenEndpoint(verifier: WagVerifier): (c: HonoLikeContext) => Promise<Response> {
  return (c) => verifier.handleTokenRequest(c.req.raw);
}
