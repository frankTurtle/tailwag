import { describe, expect, it, vi } from 'vitest';
import { createWagVerifier, handleTokenRequest, verifyWag, wagMetadata } from '../src/index.js';
import { WAG_DRAFT, WAG_GRANT_PROFILE, WAG_GRANT_TYPE, WAG_JWT_TYP, WAG_TOKEN_TYPE } from '../src/index.js';
import { WagError } from '../src/index.js';
import { AS, RESOURCE, harness } from './helpers.js';

const form = (fields: Record<string, string | string[]>, init: RequestInit = {}): Request => {
  const body = new URLSearchParams();
  for (const [k, v] of Object.entries(fields)) for (const x of Array.isArray(v) ? v : [v]) body.append(k, x);
  return new Request(`${AS}/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body,
    ...init,
  });
};

describe('token response', () => {
  it('returns a bearer token with expires_in, scope, and no refresh token', async () => {
    const h = await harness();
    const res = await h.tokenRequest(await h.mint(), { scope: 'tickets:write' });
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('no-store');
    const body = (await res.json()) as Record<string, unknown>;
    expect(body).toEqual({
      access_token: `at-${RESOURCE}-tickets:write`,
      token_type: 'Bearer',
      expires_in: 300,
      scope: 'tickets:write',
    });
  });

  it('never returns refresh_token even if the callback does', async () => {
    const h = await harness({
      issueAccessToken: () => ({ access_token: 't', expires_in: 60, refresh_token: 'nope', id_token: 'x' }) as never,
    });
    const body = (await (await h.tokenRequest(await h.mint())).json()) as Record<string, unknown>;
    expect(Object.keys(body).sort()).toEqual(['access_token', 'expires_in', 'scope', 'token_type']);
  });

  it('passes agent, registration, scope, resource and claims (without nickname) to issueAccessToken', async () => {
    const issueAccessToken = vi.fn(() => ({ access_token: 't', expires_in: 60 }));
    const h = await harness({ issueAccessToken });
    await h.tokenRequest(await h.mint());
    const call = (issueAccessToken.mock.calls[0] as unknown as [Record<string, unknown>])[0];
    expect(call).toMatchObject({ resource: RESOURCE, scope: ['tickets:read'], agent: { registrationId: 'test-issuer' }, registration: { id: 'test-issuer' } });
    expect(call['claims']).not.toHaveProperty('nickname');
    expect(call['claims']).toMatchObject({ workspace: 'wrkspc_test' });
  });

  it('allows the callback to narrow scope but not widen it', async () => {
    const narrow = await harness({ allowedScopes: ['a', 'b'], defaultScope: 'a b', issueAccessToken: () => ({ access_token: 't', expires_in: 5, scope: ['a'] }) });
    expect(((await (await narrow.tokenRequest(await narrow.mint())).json()) as { scope: string }).scope).toBe('a');
    const wide = await harness({ issueAccessToken: () => ({ access_token: 't', expires_in: 5, scope: 'admin' }) });
    expect((await wide.tokenRequest(await wide.mint())).status).toBe(500);
  });

  it.each([
    ['empty token', { access_token: '', expires_in: 5 }],
    ['missing expires_in', { access_token: 't' }],
    ['non-integer expires_in', { access_token: 't', expires_in: 1.5 }],
    ['zero expires_in', { access_token: 't', expires_in: 0 }],
  ])('fails closed on %s', async (_n, issued) => {
    const onReject = vi.fn();
    const h = await harness({ issueAccessToken: () => issued as never, onReject });
    const res = await h.tokenRequest(await h.mint());
    expect(res.status).toBe(500);
    expect(((await res.json()) as { error: string }).error).toBe('server_error');
    expect(onReject).toHaveBeenCalledTimes(1);
  });

  it('fails closed when no issueAccessToken is configured', async () => {
    const h = await harness({ issueAccessToken: undefined });
    expect((await h.tokenRequest(await h.mint())).status).toBe(500);
  });

  it('reports unexpected callback exceptions through onError without leaking them', async () => {
    const onError = vi.fn();
    const h = await harness({ issueAccessToken: () => { throw new Error('secret db password'); }, onError });
    const res = await h.tokenRequest(await h.mint());
    expect(res.status).toBe(500);
    expect(await res.text()).not.toContain('secret');
    expect(onError).toHaveBeenCalledTimes(1);
  });

  it('works through the functional API', async () => {
    const h = await harness();
    await expect(verifyWag(h.verifier, await h.mint(), { resource: RESOURCE })).resolves.toBeDefined();
    const res = await handleTokenRequest(h.verifier, form({ grant_type: WAG_GRANT_TYPE, assertion: await h.mint(), resource: RESOURCE }));
    expect(res.status).toBe(200);
  });
});

describe('error responses', () => {
  const err = async (res: Response): Promise<{ error: string; error_description: string; error_uri?: string }> =>
    (await res.json()) as never;

  it('uses invalid_grant and names the platform for bad assertions', async () => {
    const h = await harness();
    const res = await h.tokenRequest(await h.mint({ expired: true }));
    expect(res.status).toBe(400);
    const body = await err(res);
    expect(body.error).toBe('invalid_grant');
    expect(body.error_description).toContain('platform');
    expect(body.error_description).not.toContain('WAG_');
  });

  it('uses invalid_grant and names the AS admin for trust problems, identically for every cause', async () => {
    const h = await harness({}, { tenant: { claim: 'tenant', value: 'test' } });
    const other = (await import('../src/testing/index.js')).createTestIssuer;
    const unknown = await (await other({ issuer: 'https://identity.example.com/issuers/nope' })).mint({ aud: AS });
    const bodies = [
      await err(await h.tokenRequest(unknown)),
      await err(await h.tokenRequest(await h.mint({ claims: { tenant: 'x' } }))),
    ];
    expect(bodies[0]).toEqual(bodies[1]);
    expect(bodies[0]?.error).toBe('invalid_grant');
    expect(bodies[0]?.error_description).toContain('AS admin');
  });

  it('uses invalid_scope for scope the caller may not have', async () => {
    const h = await harness();
    const body = await err(await h.tokenRequest(await h.mint(), { scope: 'admin' }));
    expect(body.error).toBe('invalid_scope');
    expect(body.error_description).toContain('AS admin');
  });

  it('uses invalid_target for a bad or missing resource', async () => {
    const h = await harness();
    const denied = await err(await h.tokenRequest(await h.mint(), { resource: 'https://nope.example/mcp' }));
    expect(denied.error).toBe('invalid_target');
    expect(denied.error_description).toContain('AS admin');
    const req = form({ grant_type: WAG_GRANT_TYPE, assertion: await h.mint() });
    const missing = await err(await h.verifier.handleTokenRequest(req));
    expect(missing.error).toBe('invalid_target');
    expect(missing.error_description).toContain('platform');
  });

  it('rejects duplicate parameters', async () => {
    const h = await harness();
    const dupRes = await err(await h.verifier.handleTokenRequest(form({ grant_type: WAG_GRANT_TYPE, assertion: await h.mint(), resource: [RESOURCE, RESOURCE] })));
    expect(dupRes.error).toBe('invalid_target');
    const dupAssertion = await err(await h.verifier.handleTokenRequest(form({ grant_type: WAG_GRANT_TYPE, assertion: [await h.mint(), await h.mint()], resource: RESOURCE })));
    expect(dupAssertion.error).toBe('invalid_request');
  });

  it('uses invalid_request for malformed requests', async () => {
    const h = await harness();
    const v = h.verifier;
    expect((await err(await v.handleTokenRequest(form({ grant_type: WAG_GRANT_TYPE })))).error).toBe('invalid_request');
    expect((await err(await v.handleTokenRequest(form({ grant_type: WAG_GRANT_TYPE, assertion: 'x'.repeat(10), resource: RESOURCE })))).error).toBe('invalid_grant');
    const json = new Request(`${AS}/token`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
    expect((await err(await v.handleTokenRequest(json))).error).toBe('invalid_request');
    const huge = new Request(`${AS}/token`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'a=' + 'x'.repeat(70_000) });
    expect((await err(await v.handleTokenRequest(huge))).error).toBe('invalid_request');
    const noType = new Request(`${AS}/token`, { method: 'POST', body: 'a=b' });
    expect((await v.handleTokenRequest(noType)).status).toBe(400);
  });

  it('returns unsupported_grant_type for other grants', async () => {
    const h = await harness();
    const res = await h.verifier.handleTokenRequest(form({ grant_type: 'client_credentials' }));
    expect(res.status).toBe(400);
    expect((await err(res)).error).toBe('unsupported_grant_type');
  });

  it('answers non-POST with 405 and Allow', async () => {
    const h = await harness();
    const res = await h.verifier.handleTokenRequest(new Request(`${AS}/token`));
    expect(res.status).toBe(405);
    expect(res.headers.get('allow')).toBe('POST');
  });

  it('ignores client authentication and client_id', async () => {
    const h = await harness();
    const req = form({ grant_type: WAG_GRANT_TYPE, assertion: await h.mint(), resource: RESOURCE, client_id: 'whoever' }, {});
    req.headers.set('authorization', 'Basic Zm9vOmJhcg==');
    expect((await h.verifier.handleTokenRequest(req)).status).toBe(200);
  });

  it('includes error_uri when configured, and reports typed errors to onReject only', async () => {
    const onReject = vi.fn();
    const h = await harness({ errorUri: 'https://docs.example.com/wag', onReject });
    const res = await h.tokenRequest(await h.mint({ badTyp: true }));
    expect((await err(res)).error_uri).toBe('https://docs.example.com/wag');
    const logged = onReject.mock.calls[0]?.[0] as WagError;
    expect(logged.code).toBe('WAG_TYP_INVALID');
    expect(logged.context.iss).toBeUndefined();
    expect(JSON.stringify(await h.tokenRequest(await h.mint({ badTyp: true })).then((r) => r.json()))).not.toContain('WAG_');
  });

  it('records context in typed errors for server-side logs', async () => {
    const onReject = vi.fn();
    const h = await harness({ onReject });
    const grant = await h.mint({ jti: 'j1' });
    await h.tokenRequest(grant);
    await h.tokenRequest(grant);
    const e = onReject.mock.calls[0]?.[0] as WagError;
    expect(e.code).toBe('WAG_REPLAY');
    expect(e.context).toMatchObject({ registrationId: 'test-issuer', jti: 'j1', resource: RESOURCE });
    expect(e.actor).toBe('platform');
  });

  it('answers key outages with a retryable 503', async () => {
    const h = await harness({ fetch: (() => Promise.reject(new Error('down'))) as never });
    const res = await h.tokenRequest(await h.mint());
    expect(res.status).toBe(503);
    expect((await err(res)).error).toBe('server_error');
  });
});

describe('Anthropic sample claims', () => {
  it('accepts a grant built from the sample in the Accept WAGs guide', async () => {
    const h = await harness({ requireResource: true }, { id: 'acme', tenant: { claim: 'tenant', value: 'iss_abcdefghijklmnopqrstuv' } });
    const grant = await h.issuer.mint({
      now: h.clock.now,
      aud: [AS],
      sub: 'wimse://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv/agent/agent_011CYm1BLqPXpQRk5khsSXrs',
      jti: 'K7QZ3M2XVBN4WJ5RT6YHCD2PLE',
      claims: {
        tenant: 'iss_abcdefghijklmnopqrstuv',
        workspace: 'wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ',
        agent_id: 'agent_011CYm1BLqPXpQRk5khsSXrs',
        nickname: 'Ticket triage',
        platform: 'managed_agents',
        scope: 'tickets:read',
      },
    });
    const v = await h.verifier.verifyWag(grant, { resource: RESOURCE, scope: 'tickets:read' });
    expect(v.agent).toEqual({
      iss: h.issuer.issuer,
      sub: 'wimse://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv/agent/agent_011CYm1BLqPXpQRk5khsSXrs',
      registrationId: 'acme',
      workspace: 'wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ',
      agentId: 'agent_011CYm1BLqPXpQRk5khsSXrs',
      tenant: 'iss_abcdefghijklmnopqrstuv',
      platform: 'managed_agents',
    });
    expect(v.display.nickname).toBe('Ticket triage');
    expect(v.scope).toEqual(['tickets:read']);
  });
});

describe('metadata helper and constants', () => {
  it('adds the WAG entries without duplicating or dropping existing ones', () => {
    const m = wagMetadata({ issuer: AS, grant_types_supported: ['authorization_code'] });
    expect(m.grant_types_supported).toEqual(['authorization_code', WAG_GRANT_TYPE]);
    expect(m.authorization_grant_profiles_supported).toEqual([WAG_GRANT_PROFILE]);
    const twice = wagMetadata(m);
    expect(twice.grant_types_supported).toEqual(m.grant_types_supported);
    expect(twice.authorization_grant_profiles_supported).toEqual(m.authorization_grant_profiles_supported);
    expect(wagMetadata({ grant_types_supported: 'weird' }).grant_types_supported).toEqual([WAG_GRANT_TYPE]);
  });
  it('exports the identifiers', () => {
    expect(WAG_GRANT_TYPE).toBe('urn:ietf:params:oauth:grant-type:jwt-bearer');
    expect(WAG_GRANT_PROFILE).toBe('urn:ietf:params:oauth:grant-profile:wag');
    expect(WAG_TOKEN_TYPE).toBe('urn:ietf:params:oauth:token-type:wag');
    expect(WAG_JWT_TYP).toBe('oauth-wag+jwt');
    expect(WAG_DRAFT).toBe('draft-carleton-workload-authz-grant-02');
  });
});

describe('WagError', () => {
  it('maps every code to a standard OAuth error', () => {
    const codes = ['WAG_ASSERTION_MALFORMED', 'WAG_KEYS_UNAVAILABLE', 'WAG_REQUEST_INVALID', 'WAG_SCOPE_DENIED', 'WAG_RESOURCE_DENIED'] as const;
    for (const c of codes) {
      const e = new WagError(c, 'detail');
      expect(e.toOAuthBody().error).toMatch(/invalid_|server_error/);
      expect(e.toOAuthBody().error_description).toMatch(/AS admin|platform/);
      expect(e.message).toContain('detail');
    }
    expect(new WagError('WAG_REPLAY').message).toBe('WAG_REPLAY');
  });
});

describe('createWagVerifier surface', () => {
  it('exposes config', async () => {
    const h = await harness();
    expect(createWagVerifier(h.verifier.config).config.issuer).toBe(AS);
  });
});
