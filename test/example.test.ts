// SPDX-FileCopyrightText: 2026 Barret Nobel
// SPDX-License-Identifier: MIT

import { describe, expect, it } from 'vitest';
import { createApp } from '../examples/hono-mcp/src/app.js';
import { WAG_GRANT_TYPE } from '../src/index.js';
import { createTestIssuer, runChecks } from '../src/testing/index.js';

const ORIGIN = 'http://localhost:8787';

async function setup() {
  const issuer = await createTestIssuer({ issuer: 'http://localhost:4455' });
  const app = await createApp({ origin: ORIGIN, trustedIssuers: [{ id: 't', issuer: issuer.issuer }], allowLocalhostHttp: true, fetch: issuer.fetch });
  const appFetch = ((input: RequestInfo | URL, init?: RequestInit) => Promise.resolve(app.request(new Request(input, init)))) as typeof fetch;
  const token = (assertion: string, resource = `${ORIGIN}/mcp`): Promise<Response> =>
    Promise.resolve(app.request('/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ grant_type: WAG_GRANT_TYPE, assertion, resource }) }));
  const rpc = (accessToken: string | undefined, body: unknown): Promise<Response> =>
    Promise.resolve(app.request('/mcp', { method: 'POST', headers: { 'content-type': 'application/json', ...(accessToken ? { authorization: `Bearer ${accessToken}` } : {}) }, body: JSON.stringify(body) }));
  return { issuer, app, appFetch, token, rpc };
}

describe('examples/hono-mcp end to end', () => {
  it('advertises WAG metadata', async () => {
    const { app } = await setup();
    const meta = (await (await app.request('/.well-known/oauth-authorization-server')).json()) as Record<string, string[]>;
    expect(meta['grant_types_supported']).toContain(WAG_GRANT_TYPE);
    expect(meta['authorization_grant_profiles_supported']).toContain('urn:ietf:params:oauth:grant-profile:wag');
    const prm = (await (await app.request('/.well-known/oauth-protected-resource')).json()) as { resource: string };
    expect(prm.resource).toBe(`${ORIGIN}/mcp`);
  });

  it('accepts a grant and serves MCP with the issued token', async () => {
    const { issuer, token, rpc } = await setup();
    const res = await token(await issuer.mint({ aud: ORIGIN, scope: 'tickets:read' }));
    expect(res.status).toBe(200);
    const body = (await res.json()) as { access_token: string; refresh_token?: string; scope: string };
    expect(body.refresh_token).toBeUndefined();
    expect(body.scope).toBe('tickets:read');
    const init = await rpc(body.access_token, { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    expect(init.status).toBe(200);
    const call = (await (await rpc(body.access_token, { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'whoami' } })).json()) as { result: { content: Array<{ text: string }> } };
    expect(JSON.parse(call.result.content[0]!.text)).toMatchObject({ scope: 'tickets:read' });
    expect((await rpc(body.access_token, { jsonrpc: '2.0', method: 'notifications/initialized' })).status).toBe(202);
    const list = (await (await rpc(body.access_token, { jsonrpc: '2.0', id: 3, method: 'tools/list' })).json()) as { result: { tools: unknown[] } };
    expect(list.result.tools).toHaveLength(1);
    for (const method of ['ping', 'nope']) expect((await rpc(body.access_token, { jsonrpc: '2.0', id: 4, method })).status).toBe(200);
    expect((await rpc(body.access_token, { nonsense: true })).status).toBe(400);
  });

  it('rejects the broken variants', async () => {
    const { issuer, token } = await setup();
    const broken = [{ expired: true }, { badTyp: true }, { hs256: true }, { algNone: true }, { jwkInject: true }, { nbfFuture: true }, { longLived: true }] as const;
    for (const variant of broken) {
      const res = await token(await issuer.mint({ aud: ORIGIN, ...variant }));
      expect(res.status, JSON.stringify(variant)).toBe(400);
      expect(((await res.json()) as { error: string }).error).toBe('invalid_grant');
    }
    expect((await token(await issuer.mint({ aud: ORIGIN }), 'https://elsewhere.example/mcp')).status).toBe(400);
  });

  it('rejects MCP calls without a valid token', async () => {
    const { rpc } = await setup();
    const res = await rpc(undefined, { jsonrpc: '2.0', id: 1, method: 'ping' });
    expect(res.status).toBe(401);
    expect(res.headers.get('www-authenticate')).toContain('oauth-protected-resource');
    expect((await rpc('garbage', { jsonrpc: '2.0', id: 1, method: 'ping' })).status).toBe(401);
  });

  it('serves no SSE stream on GET /mcp', async () => {
    const { app } = await setup();
    expect((await app.request('/mcp')).status).toBe(405);
  });

  it('passes the conformance checker with every rule green', async () => {
    const { issuer, appFetch } = await setup();
    const results = await runChecks({
      tokenEndpoint: `${ORIGIN}/token`,
      issuer,
      aud: ORIGIN,
      resource: `${ORIGIN}/mcp`,
      scope: 'tickets:read',
      forbiddenScope: 'admin',
      forbiddenResource: 'https://elsewhere.example/mcp',
      fetch: appFetch,
    });
    expect(results.filter((r) => !r.pass)).toEqual([]);
    expect(results.length).toBeGreaterThanOrEqual(15);
  });

  it('the checker flags a non-conforming AS', async () => {
    const { issuer } = await setup();
    const lax = (async () => new Response(JSON.stringify({ access_token: 'x', token_type: 'Bearer', expires_in: 5, refresh_token: 'r' }))) as unknown as typeof fetch;
    const results = await runChecks({ tokenEndpoint: `${ORIGIN}/token`, issuer, resource: `${ORIGIN}/mcp`, fetch: lax });
    expect(results.some((r) => !r.pass)).toBe(true);
    expect(results.find((r) => r.step === 0)?.detail).toContain('refresh_token');
    const down = (() => Promise.reject(new Error('refused'))) as unknown as typeof fetch;
    expect((await runChecks({ tokenEndpoint: `${ORIGIN}/token`, issuer, resource: `${ORIGIN}/mcp`, fetch: down })).every((r) => !r.pass)).toBe(true);
  });
});
