// SPDX-FileCopyrightText: 2026 Barret Nobel
// SPDX-License-Identifier: MIT

import express from 'express';
import { Hono } from 'hono';
import type { AddressInfo } from 'node:net';
import { describe, expect, it } from 'vitest';
import { wagTokenEndpoint as honoEndpoint } from '../src/hono.js';
import { wagTokenEndpoint as expressEndpoint } from '../src/express.js';
import { WAG_GRANT_TYPE } from '../src/index.js';
import { AS, RESOURCE, harness } from './helpers.js';

const body = (assertion: string): URLSearchParams =>
  new URLSearchParams({ grant_type: WAG_GRANT_TYPE, assertion, resource: RESOURCE });

describe('hono adapter', () => {
  it('serves the token endpoint', async () => {
    const h = await harness();
    const app = new Hono();
    app.post('/token', honoEndpoint(h.verifier));
    const res = await app.request(`${AS}/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: body(await h.mint()),
    });
    expect(res.status).toBe(200);
    expect(((await res.json()) as { token_type: string }).token_type).toBe('Bearer');
  });
});

async function withExpress<T>(
  setup: (app: express.Express) => void,
  fn: (url: string) => Promise<T>,
): Promise<T> {
  const app = express();
  setup(app);
  const server = app.listen(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  try {
    return await fn(`http://127.0.0.1:${(server.address() as AddressInfo).port}/token`);
  } finally {
    await new Promise((r) => server.close(r));
  }
}

describe('express adapter', () => {
  it('works without a body parser', async () => {
    const h = await harness();
    const grant = await h.mint();
    const status = await withExpress(
      (app) => app.post('/token', expressEndpoint(h.verifier)),
      async (url) => {
        const res = await fetch(url, { method: 'POST', body: body(grant) });
        expect(res.headers.get('cache-control')).toBe('no-store');
        return res.status;
      },
    );
    expect(status).toBe(200);
  });

  it('works behind express.urlencoded()', async () => {
    const h = await harness();
    const grant = await h.mint();
    const res = await withExpress(
      (app) => {
        app.use(express.urlencoded({ extended: false }));
        app.post('/token', expressEndpoint(h.verifier));
      },
      async (url) => (await fetch(url, { method: 'POST', body: body(grant) })).json() as Promise<{ access_token: string }>,
    );
    expect(res.access_token).toContain('at-');
  });

  it('works behind express.text() and handles repeated values', async () => {
    const h = await harness();
    const grant = await h.mint();
    const status = await withExpress(
      (app) => {
        app.use(express.text({ type: '*/*' }));
        app.post('/token', expressEndpoint(h.verifier));
      },
      async (url) => {
        const res = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: `${body(grant)}&resource=${encodeURIComponent(RESOURCE)}` });
        return res.status;
      },
    );
    expect(status).toBe(400); // duplicate resource
  });

  it('rejects oversized bodies and non-POST', async () => {
    const h = await harness();
    const out = await withExpress(
      (app) => app.all('/token', expressEndpoint(h.verifier)),
      async (url) => ({
        big: (await fetch(url, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'a=' + 'x'.repeat(70_000) })).status,
        get: (await fetch(url)).status,
      }),
    );
    expect(out).toEqual({ big: 400, get: 405 });
  });

  it('handles array body values from a custom parser', async () => {
    const h = await harness();
    const grant = await h.mint();
    const status = await withExpress(
      (app) => {
        app.use(express.urlencoded({ extended: true }));
        app.post('/token', expressEndpoint(h.verifier));
      },
      async (url) => (await fetch(url, { method: 'POST', body: `${body(grant)}&scope=tickets:read&scope=tickets:write` })).status,
    );
    expect(status).toBe(400);
  });
});
