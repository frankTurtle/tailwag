// SPDX-FileCopyrightText: 2026 Barret Nobel
// SPDX-License-Identifier: MIT

import type { IncomingMessage, ServerResponse } from 'node:http';
import { DEFAULTS } from './constants.js';
import type { WagVerifier } from './types.js';

type ExpressReq = IncomingMessage & { body?: unknown; originalUrl?: string; protocol?: string };

async function readBody(req: ExpressReq): Promise<string> {
  if (typeof req.body === 'string') return req.body;
  if (Buffer.isBuffer(req.body)) return req.body.toString('utf8');
  if (req.body && typeof req.body === 'object' && Object.keys(req.body).length > 0) {
    // Already parsed by express.urlencoded(): serialize it back.
    const params = new URLSearchParams();
    for (const [k, v] of Object.entries(req.body as Record<string, unknown>)) {
      for (const x of Array.isArray(v) ? v : [v]) params.append(k, String(x));
    }
    return params.toString();
  }
  let size = 0;
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size <= DEFAULTS.maxRequestBytes) chunks.push(chunk as Buffer); // keep draining, stop buffering
  }
  // Oversized: hand the core an over-limit body so it answers invalid_request.
  if (size > DEFAULTS.maxRequestBytes) return 'x'.repeat(DEFAULTS.maxRequestBytes + 1);
  return Buffer.concat(chunks).toString('utf8');
}

/**
 * Express (or plain Node `http`) handler for the token endpoint. Works with or without
 * `express.urlencoded()` in front of it.
 *
 * ```ts
 * app.post('/token', wagTokenEndpoint(verifier));
 * ```
 */
export function wagTokenEndpoint(
  verifier: WagVerifier,
): (req: ExpressReq, res: ServerResponse) => Promise<void> {
  return async (req, res) => {
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) {
      if (Array.isArray(v)) for (const x of v) headers.append(k, x);
      else if (v !== undefined) headers.set(k, v);
    }
    const hasBody = req.method !== 'GET' && req.method !== 'HEAD';
    const body = hasBody ? await readBody(req) : undefined;
    if (hasBody && req.body !== undefined && typeof req.body === 'object') {
      headers.set('content-type', 'application/x-www-form-urlencoded');
    }
    const url = `${req.protocol ?? 'http'}://${req.headers.host ?? 'localhost'}${req.originalUrl ?? req.url ?? '/'}`;
    const response = await verifier.handleTokenRequest(
      new Request(url, { method: req.method ?? 'POST', headers, ...(body === undefined ? {} : { body }) }),
    );
    res.writeHead(response.status, Object.fromEntries(response.headers));
    res.end(await response.text());
  };
}
