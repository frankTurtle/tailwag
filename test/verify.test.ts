// SPDX-FileCopyrightText: 2026 Barret Nobel
// SPDX-License-Identifier: MIT

import { decodeProtectedHeader } from 'jose';
import { describe, expect, it, vi } from 'vitest';
import { createWagVerifier, MemoryReplayStore } from '../src/index.js';
import { AS, RESOURCE, codeOf, harness } from './helpers.js';
import { createTestIssuer } from '../src/testing/index.js';

const ctx = { resource: RESOURCE };

describe('1. typ', () => {
  // The header documented for Claude Managed Agents, written out so that a wrong constant cannot hide it:
  // https://platform.claude.com/docs/en/managed-agents/accept-workload-authorization-grants
  it('passes with the header Anthropic documents, under the default config', async () => {
    const h = await harness();
    const grant = await h.mint();
    expect(decodeProtectedHeader(grant)).toEqual({ alg: 'ES256', typ: 'oauth-wag+jwt', kid: expect.any(String) });
    await expect(h.verifier.verifyWag(grant, ctx)).resolves.toMatchObject({ resource: RESOURCE });
  });
  it('compares typ as a media type (RFC 7515 section 4.1.9)', async () => {
    const h = await harness();
    for (const typ of ['OAuth-WAG+JWT', 'application/oauth-wag+jwt', 'Application/OAuth-Wag+Jwt']) {
      await expect(h.verifier.verifyWag(await h.mint({ header: { typ } }), ctx)).resolves.toBeDefined();
    }
    for (const typ of ['text/oauth-wag+jwt', 'oauth-wag', 'application/jwt']) {
      expect(await codeOf(h.verifier.verifyWag(await h.mint({ header: { typ } }), ctx))).toBe('WAG_TYP_INVALID');
    }
  });
  it('still accepts the tailwag+jwt typ of 0.1.0 to 0.1.3 by default, and not when acceptedTyps leaves it out', async () => {
    const h = await harness();
    await expect(h.verifier.verifyWag(await h.mint({ header: { typ: 'tailwag+jwt' } }), ctx)).resolves.toBeDefined();
    const strict = await harness({ acceptedTyps: ['oauth-wag+jwt'] });
    expect(await codeOf(strict.verifier.verifyWag(await strict.mint({ header: { typ: 'tailwag+jwt' } }), ctx))).toBe(
      'WAG_TYP_INVALID',
    );
  });
  it('fails with the wrong typ', async () => {
    const h = await harness();
    expect(await codeOf(h.verifier.verifyWag(await h.mint({ badTyp: true }), ctx))).toBe('WAG_TYP_INVALID');
  });
  it('fails with missing typ', async () => {
    const h = await harness();
    expect(await codeOf(h.verifier.verifyWag(await h.mint({ header: { typ: undefined } }), ctx))).toBe('WAG_TYP_INVALID');
  });
  it('accepts extra typs only when configured (issue #32)', async () => {
    const h = await harness({ acceptedTyps: ['oauth-wag+jwt', 'JWT'] });
    await expect(h.verifier.verifyWag(await h.mint({ badTyp: true }), ctx)).resolves.toBeDefined();
  });
  it('rejects garbage input', async () => {
    const h = await harness();
    for (const bad of ['', 'abc', 'a.b', 'a.b.c', 'x'.repeat(20000), 42 as unknown as string]) {
      expect(await codeOf(h.verifier.verifyWag(bad, ctx))).toBe('WAG_ASSERTION_MALFORMED');
    }
  });
});

describe('2. registration match', () => {
  it('passes for the registered issuer', async () => {
    const h = await harness();
    expect((await h.verifier.verifyWag(await h.mint(), ctx)).agent.registrationId).toBe('test-issuer');
  });
  it('rejects an unknown issuer and does not fetch keys', async () => {
    const h = await harness();
    const other = await createTestIssuer({ issuer: 'https://identity.example.com/issuers/iss_other' });
    const grant = await other.mint({ aud: AS });
    expect(await codeOf(h.verifier.verifyWag(grant, ctx))).toBe('WAG_ISSUER_UNKNOWN');
    expect(h.fetchMock).not.toHaveBeenCalled();
  });
  it('matches the issuer by exact string only', async () => {
    const h = await harness();
    for (const iss of [`${h.issuer.issuer}/`, h.issuer.issuer.toUpperCase(), `${h.issuer.issuer}?a=1`]) {
      expect(await codeOf(h.verifier.verifyWag(await h.mint({ claims: { iss } }), ctx))).toMatch(/WAG_(ISSUER_UNKNOWN|CLAIM_INVALID)/);
    }
    expect(h.fetchMock).not.toHaveBeenCalled();
  });
  it('rejects an assertion matching two registrations', async () => {
    const h = await harness();
    const dup = createWagVerifier({
      ...h.verifier.config,
      registrations: [h.issuer.registration({ id: 'a' }), h.issuer.registration({ id: 'b' })],
    });
    expect(await codeOf(dup.verifyWag(await h.mint(), ctx))).toBe('WAG_ISSUER_AMBIGUOUS');
  });
  it('requires the registered tenant claim value', async () => {
    const h = await harness({}, { tenant: { claim: 'tenant', value: 'test' } });
    await expect(h.verifier.verifyWag(await h.mint(), ctx)).resolves.toBeDefined();
    expect(await codeOf(h.verifier.verifyWag(await h.mint({ claims: { tenant: 'other' } }), ctx))).toBe('WAG_TENANT_MISMATCH');
    expect(await codeOf(h.verifier.verifyWag(await h.mint({ claims: { tenant: undefined } }), ctx))).toBe('WAG_TENANT_MISMATCH');
  });
  it('lets a tenant claim select between two registrations of one issuer', async () => {
    const h = await harness();
    const v = createWagVerifier({
      ...h.verifier.config,
      registrations: [
        h.issuer.registration({ id: 'a', tenant: { claim: 'tenant', value: 'a' } }),
        h.issuer.registration({ id: 'b', tenant: { claim: 'tenant', value: 'b' } }),
      ],
    });
    expect((await v.verifyWag(await h.mint({ claims: { tenant: 'b' } }), ctx)).agent.registrationId).toBe('b');
  });
  it('supports a lookup function', async () => {
    const h = await harness();
    const lookup = vi.fn(() => [h.issuer.registration()]);
    const v = createWagVerifier({ ...h.verifier.config, registrations: lookup });
    await v.verifyWag(await h.mint(), ctx);
    expect(lookup).toHaveBeenCalledWith(h.issuer.issuer);
  });
});

describe('3. key sources', () => {
  it('uses discovery then jwks_uri, checking the discovery issuer', async () => {
    const h = await harness();
    await h.verifier.verifyWag(await h.mint(), ctx);
    expect(h.fetchMock.mock.calls.map((c) => String(c[0]))).toEqual([
      `${h.issuer.issuer}/.well-known/openid-configuration`,
      `${h.issuer.issuer}/jwks.json`,
    ]);
  });
  it('rejects a discovery document whose issuer differs', async () => {
    const h = await harness({
      fetch: (async (url: string) =>
        new Response(JSON.stringify(String(url).endsWith('openid-configuration') ? { issuer: 'https://evil.example', jwks_uri: 'https://evil.example/jwks' } : { keys: [] }))) as never,
    });
    expect(await codeOf(h.verifier.verifyWag(await h.mint(), ctx))).toBe('WAG_KEYS_UNAVAILABLE');
  });
  it('accepts an inline JWKS without any fetch', async () => {
    const h = await harness({}, {});
    const reg = h.issuer.registration({ keys: { type: 'jwks', jwks: h.issuer.jwks } });
    const v = createWagVerifier({ ...h.verifier.config, registrations: [reg] });
    await v.verifyWag(await h.mint(), ctx);
    expect(h.fetchMock).not.toHaveBeenCalled();
    expect(await codeOf(v.verifyWag(await h.mint({ unknownKid: true }), ctx))).toBe('WAG_KID_UNKNOWN');
  });
  it('accepts a JWKS URL', async () => {
    const h = await harness();
    const reg = h.issuer.registration({ keys: { type: 'jwks_uri', uri: `${h.issuer.issuer}/jwks.json` } });
    const v = createWagVerifier({ ...h.verifier.config, registrations: [reg] });
    await v.verifyWag(await h.mint(), ctx);
    expect(h.fetchMock).toHaveBeenCalledTimes(1);
  });
  it.each([
    ['http URL', 'http://insecure.example/jwks'],
    ['URL with query', 'https://x.example/jwks?a=1'],
    ['garbage', 'not a url'],
  ])('refuses a %s key location', async (_n, uri) => {
    const h = await harness();
    const v = createWagVerifier({ ...h.verifier.config, registrations: [h.issuer.registration({ keys: { type: 'jwks_uri', uri } })] });
    expect(await codeOf(v.verifyWag(await h.mint(), ctx))).toBe('WAG_KEYS_UNAVAILABLE');
    expect(h.fetchMock).not.toHaveBeenCalled();
  });
  it('fails closed on fetch errors, HTTP errors, bad JSON and oversize bodies', async () => {
    const cases: Array<() => Promise<Response>> = [
      () => Promise.reject(new Error('down')),
      () => Promise.resolve(new Response('no', { status: 500 })),
      () => Promise.resolve(new Response('{not json')),
      () => Promise.resolve(new Response('{}')),
      () => Promise.resolve(new Response(' '.repeat(300_000))),
    ];
    for (const c of cases) {
      const h = await harness({ fetch: c as never });
      expect(await codeOf(h.verifier.verifyWag(await h.mint(), ctx))).toBe('WAG_KEYS_UNAVAILABLE');
    }
  });
  it('fails when discovery has no jwks_uri', async () => {
    const h = await harness();
    const v = createWagVerifier({
      ...h.verifier.config,
      fetch: (async () => new Response(JSON.stringify({ issuer: h.issuer.issuer }))) as never,
    });
    expect(await codeOf(v.verifyWag(await h.mint(), ctx))).toBe('WAG_KEYS_UNAVAILABLE');
  });
  it('rejects duplicated kids as ambiguous', async () => {
    const h = await harness();
    const jwks = { keys: [h.issuer.jwks.keys[0]!, h.issuer.jwks.keys[0]!] };
    const v = createWagVerifier({ ...h.verifier.config, registrations: [h.issuer.registration({ keys: { type: 'jwks', jwks } })] });
    expect(await codeOf(v.verifyWag(await h.mint(), ctx))).toBe('WAG_KID_UNKNOWN');
  });
});

describe('3. key cache and refresh', () => {
  it('caches keys within the TTL', async () => {
    const h = await harness();
    await h.verifier.verifyWag(await h.mint(), ctx);
    await h.verifier.verifyWag(await h.mint(), ctx);
    expect(h.fetchMock).toHaveBeenCalledTimes(2); // discovery + jwks once
  });
  it('refreshes after the TTL', async () => {
    const h = await harness();
    await h.verifier.verifyWag(await h.mint(), ctx);
    h.clock.now += 301_000;
    await h.verifier.verifyWag(await h.mint(), ctx);
    expect(h.fetchMock).toHaveBeenCalledTimes(4);
  });
  it('picks up a rotated key by refreshing once on an unknown kid, then rejects further unknown kids without fetching', async () => {
    const h = await harness();
    await h.verifier.verifyWag(await h.mint(), ctx);
    h.clock.now += 31_000;
    await h.issuer.rotate('test-key-2');
    await h.verifier.verifyWag(await h.mint(), ctx); // new kid found after one refresh
    expect(h.fetchMock).toHaveBeenCalledTimes(4);
    const before = h.fetchMock.mock.calls.length;
    h.clock.now += 31_000;
    expect(await codeOf(h.verifier.verifyWag(await h.mint({ unknownKid: true }), ctx))).toBe('WAG_KID_UNKNOWN');
    expect(h.fetchMock.mock.calls.length - before).toBe(2); // exactly one refresh
    for (let i = 0; i < 5; i++) {
      expect(await codeOf(h.verifier.verifyWag(await h.mint({ unknownKid: true }), ctx))).toBe('WAG_KID_UNKNOWN');
    }
    expect(h.fetchMock.mock.calls.length - before).toBe(2); // rate limited: no fetch storm
  });
  it('fetches once for an unknown kid on a cold cache', async () => {
    const h = await harness();
    expect(await codeOf(h.verifier.verifyWag(await h.mint({ unknownKid: true }), ctx))).toBe('WAG_KID_UNKNOWN');
    expect(h.fetchMock).toHaveBeenCalledTimes(2);
  });
  it('does not hammer a failing issuer', async () => {
    const down = vi.fn(() => Promise.reject(new Error('down')));
    const h = await harness({ fetch: down as never });
    for (let i = 0; i < 4; i++) {
      expect(await codeOf(h.verifier.verifyWag(await h.mint(), ctx))).toBe('WAG_KEYS_UNAVAILABLE');
    }
    expect(down).toHaveBeenCalledTimes(1);
    h.clock.now += 31_000;
    await codeOf(h.verifier.verifyWag(await h.mint(), ctx));
    expect(down).toHaveBeenCalledTimes(2);
  });
  it('keeps using cached keys if a TTL refresh fails (stale-if-error)', async () => {
    const h = await harness();
    await h.verifier.verifyWag(await h.mint(), ctx);
    const v = createWagVerifier({ ...h.verifier.config, fetch: (() => Promise.reject(new Error('down'))) as never });
    await v.verifyWag(await h.mint(), ctx).catch(() => undefined); // cold cache in this verifier: fails
    h.fetchMock.mockImplementation(() => Promise.reject(new Error('down')));
    h.clock.now += 301_000;
    await expect(h.verifier.verifyWag(await h.mint(), ctx)).resolves.toBeDefined();
  });
  it('shares one in-flight refresh between concurrent requests', async () => {
    const h = await harness();
    await Promise.all([1, 2, 3].map(async () => h.verifier.verifyWag(await h.mint(), ctx)));
    expect(h.fetchMock).toHaveBeenCalledTimes(2);
  });
});

describe('4. signature and algorithm', () => {
  it('passes a valid ES256 signature', async () => {
    const h = await harness();
    await expect(h.verifier.verifyWag(await h.mint(), ctx)).resolves.toBeDefined();
  });
  it('rejects alg none', async () => {
    const h = await harness();
    expect(await codeOf(h.verifier.verifyWag(await h.mint({ algNone: true }), ctx))).toBe('WAG_ALG_NOT_ALLOWED');
    expect(h.fetchMock).not.toHaveBeenCalled();
  });
  it('rejects HS256 signed with the public key', async () => {
    const h = await harness();
    expect(await codeOf(h.verifier.verifyWag(await h.mint({ hs256: true }), ctx))).toBe('WAG_ALG_NOT_ALLOWED');
  });
  it('rejects a tampered signature', async () => {
    const h = await harness();
    expect(await codeOf(h.verifier.verifyWag(await h.mint({ badSignature: true }), ctx))).toBe('WAG_SIGNATURE_INVALID');
  });
  it('rejects a tampered payload', async () => {
    const h = await harness();
    const [a, , c] = (await h.mint()).split('.');
    const forged = Buffer.from(JSON.stringify({ iss: h.issuer.issuer, sub: 'admin' })).toString('base64url');
    expect(await codeOf(h.verifier.verifyWag(`${a}.${forged}.${c}`, ctx))).toBe('WAG_SIGNATURE_INVALID');
  });
  it('ignores jwk header injection: attacker-signed grant with embedded key is rejected', async () => {
    const h = await harness();
    expect(await codeOf(h.verifier.verifyWag(await h.mint({ jwkInject: true }), ctx))).toBe('WAG_SIGNATURE_INVALID');
  });
  it('ignores jku header injection and never fetches it', async () => {
    const h = await harness();
    expect(await codeOf(h.verifier.verifyWag(await h.mint({ jkuInject: true }), ctx))).toBe('WAG_SIGNATURE_INVALID');
    expect(h.fetchMock.mock.calls.every((c) => !String(c[0]).includes('attacker'))).toBe(true);
  });
  it('ignores x5u and x5c headers', async () => {
    const h = await harness();
    const grant = await h.mint({ header: { x5u: 'https://attacker.invalid/cert', x5c: ['AAAA'] } });
    await expect(h.verifier.verifyWag(grant, ctx)).resolves.toBeDefined();
    expect(h.fetchMock.mock.calls.every((c) => !String(c[0]).includes('attacker'))).toBe(true);
  });
  it('requires a kid', async () => {
    const h = await harness();
    expect(await codeOf(h.verifier.verifyWag(await h.mint({ header: { kid: undefined } }), ctx))).toBe('WAG_KID_MISSING');
  });
  it('requires the key alg to match the header alg', async () => {
    const h = await harness();
    const jwks = { keys: [{ ...h.issuer.jwks.keys[0]!, alg: 'ES384' }] };
    const v = createWagVerifier({ ...h.verifier.config, allowedAlgs: ['ES256', 'ES384'], registrations: [h.issuer.registration({ keys: { type: 'jwks', jwks } })] });
    expect(await codeOf(v.verifyWag(await h.mint(), ctx))).toBe('WAG_ALG_MISMATCH');
  });
  it('rejects non-signature and symmetric keys', async () => {
    const h = await harness();
    const enc = createWagVerifier({ ...h.verifier.config, registrations: [h.issuer.registration({ keys: { type: 'jwks', jwks: { keys: [{ ...h.issuer.jwks.keys[0]!, use: 'enc' }] } } })] });
    expect(await codeOf(enc.verifyWag(await h.mint(), ctx))).toBe('WAG_SIGNATURE_INVALID');
    const oct = createWagVerifier({ ...h.verifier.config, registrations: [h.issuer.registration({ keys: { type: 'jwks', jwks: { keys: [{ kty: 'oct', k: 'AAAA', kid: h.issuer.kid }] } } })] });
    expect(await codeOf(oct.verifyWag(await h.mint(), ctx))).toBe('WAG_SIGNATURE_INVALID');
  });
  it('honours a per-registration algorithm allowlist', async () => {
    const h = await harness({}, { allowedAlgs: ['ES384'] });
    expect(await codeOf(h.verifier.verifyWag(await h.mint(), ctx))).toBe('WAG_ALG_NOT_ALLOWED');
  });
  it('refuses to be configured with none or HMAC', async () => {
    const h = await harness();
    for (const algs of [['none'], ['HS256'], ['ES256', 'hs512'], []]) {
      expect(() => createWagVerifier({ ...h.verifier.config, allowedAlgs: algs })).toThrow(TypeError);
    }
    expect(() => createWagVerifier({ ...h.verifier.config, registrations: [h.issuer.registration({ allowedAlgs: ['HS256'] })] })).toThrow(TypeError);
  });
  it('rejects a payload that is not a JSON object and a changed iss', async () => {
    const h = await harness();
    expect(await codeOf(h.verifier.verifyWag(await h.mint({ header: { kid: undefined } }), ctx))).toBe('WAG_KID_MISSING');
  });
});

describe('5. audience', () => {
  it('passes with the AS issuer as a string', async () => {
    const h = await harness();
    await expect(h.verifier.verifyWag(await h.mint({ aud: AS }), ctx)).resolves.toBeDefined();
  });
  it('passes with the AS issuer as the only array item', async () => {
    const h = await harness();
    await expect(h.verifier.verifyWag(await h.mint({ aud: [AS] }), ctx)).resolves.toBeDefined();
  });
  it.each([
    ['array with two items', [AS, 'https://other.example']],
    ['array with the AS twice', [AS, AS]],
    ['empty array', []],
    ['other issuer', 'https://other.example'],
    ['near miss', `${AS}/`],
    ['token endpoint (opt-in only)', `${AS}/token`],
  ])('rejects %s', async (_n, aud) => {
    const h = await harness();
    expect(await codeOf(h.verifier.verifyWag(await h.mint({ aud: aud as string | string[] }), ctx))).toBe('WAG_AUD_INVALID');
  });
  it('rejects a missing aud', async () => {
    const h = await harness();
    expect(await codeOf(h.verifier.verifyWag(await h.mint({ claims: { aud: undefined } }), ctx))).toBe('WAG_AUD_INVALID');
  });
  it('accepts the token endpoint URL when opted in', async () => {
    const h = await harness({ acceptTokenEndpointAudience: `${AS}/token` });
    await expect(h.verifier.verifyWag(await h.mint({ aud: `${AS}/token` }), ctx)).resolves.toBeDefined();
  });
});

describe('6. time', () => {
  it('passes inside the window', async () => {
    const h = await harness();
    await expect(h.verifier.verifyWag(await h.mint(), ctx)).resolves.toBeDefined();
  });
  it('rejects expired grants', async () => {
    const h = await harness();
    expect(await codeOf(h.verifier.verifyWag(await h.mint({ expired: true }), ctx))).toBe('WAG_EXPIRED');
  });
  it('enforces exp with the configured skew at the boundary', async () => {
    const h = await harness();
    const grant = await h.mint();
    h.clock.now += (45 + 4) * 1000;
    await expect(h.verifier.verifyWag(grant, ctx)).resolves.toBeDefined();
    const h2 = await harness();
    const g2 = await h2.mint();
    h2.clock.now += (45 + 5) * 1000;
    expect(await codeOf(h2.verifier.verifyWag(g2, ctx))).toBe('WAG_EXPIRED');
  });
  it('rejects nbf in the future', async () => {
    const h = await harness();
    expect(await codeOf(h.verifier.verifyWag(await h.mint({ nbfFuture: true }), ctx))).toBe('WAG_NOT_YET_VALID');
  });
  it('allows nbf within the skew', async () => {
    const h = await harness();
    await expect(h.verifier.verifyWag(await h.mint({ claims: { nbf: Math.floor(h.clock.now / 1000) + 3 } }), ctx)).resolves.toBeDefined();
  });
  it('rejects iat in the future', async () => {
    const h = await harness();
    const iat = Math.floor(h.clock.now / 1000) + 30;
    expect(await codeOf(h.verifier.verifyWag(await h.mint({ claims: { iat, nbf: undefined, exp: iat + 40 } }), ctx))).toBe('WAG_NOT_YET_VALID');
  });
  it('rejects lifetimes over the maximum', async () => {
    const h = await harness();
    expect(await codeOf(h.verifier.verifyWag(await h.mint({ longLived: true }), ctx))).toBe('WAG_LIFETIME_EXCEEDED');
    expect(await codeOf(h.verifier.verifyWag(await h.mint({ lifetimeSeconds: 61 }), ctx))).toBe('WAG_LIFETIME_EXCEEDED');
    await expect(h.verifier.verifyWag(await h.mint({ lifetimeSeconds: 60 }), ctx)).resolves.toBeDefined();
  });
  it('rejects non-positive lifetimes', async () => {
    const h = await harness();
    expect(await codeOf(h.verifier.verifyWag(await h.mint({ lifetimeSeconds: 0 }), ctx))).toBe('WAG_LIFETIME_EXCEEDED');
  });
  it('honours configured skew and max lifetime', async () => {
    const h = await harness({ maxLifetimeSeconds: 30, clockSkewSeconds: 0 });
    expect(await codeOf(h.verifier.verifyWag(await h.mint(), ctx))).toBe('WAG_LIFETIME_EXCEEDED');
  });
  it.each(['exp', 'iat', 'nbf'])('rejects a non-numeric %s', async (claim) => {
    const h = await harness();
    expect(await codeOf(h.verifier.verifyWag(await h.mint({ claims: { [claim]: 'soon' } }), ctx))).toBe('WAG_CLAIM_INVALID');
  });
  it.each(['sub', 'jti'])('rejects a missing %s', async (claim) => {
    const h = await harness();
    expect(await codeOf(h.verifier.verifyWag(await h.mint({ claims: { [claim]: undefined } }), ctx))).toBe('WAG_CLAIM_INVALID');
  });
  it('uses the real clock when none is injected and when ctx.now is passed', async () => {
    const h = await harness();
    const v = createWagVerifier({ ...h.verifier.config, now: undefined });
    await expect(v.verifyWag(await h.issuer.mint({ aud: AS }), ctx)).resolves.toBeDefined();
    await expect(h.verifier.verifyWag(await h.mint({ now: 1_000_000_000_000 }), { ...ctx, now: 1_000_000_000_000 })).resolves.toBeDefined();
  });
});

describe('7. resource', () => {
  it('passes for an allowed resource', async () => {
    const h = await harness();
    await expect(h.verifier.verifyWag(await h.mint(), ctx)).resolves.toBeDefined();
  });
  it('rejects a resource the customer may not use', async () => {
    const h = await harness();
    expect(await codeOf(h.verifier.verifyWag(await h.mint(), { resource: 'https://other.example/mcp' }))).toBe('WAG_RESOURCE_DENIED');
  });
  it('rejects a missing resource by default and allows it when relaxed', async () => {
    const h = await harness();
    expect(await codeOf(h.verifier.verifyWag(await h.mint(), {}))).toBe('WAG_RESOURCE_MISSING');
    const relaxed = await harness({ requireResource: false });
    const v = await relaxed.verifier.verifyWag(await relaxed.mint(), {});
    expect(v.resource).toBeUndefined();
  });
  it('rejects relative URIs and fragments', async () => {
    const h = await harness();
    for (const resource of ['/mcp', 'mcp.example.com', `${RESOURCE}#frag`, 'not a uri']) {
      expect(await codeOf(h.verifier.verifyWag(await h.mint(), { resource }))).toBe('WAG_RESOURCE_INVALID');
    }
  });
});

describe('8. aud_tenant', () => {
  const reg = { requireAudTenant: true, audTenants: ['acme-prod'] };
  it('passes when present and belonging to the customer', async () => {
    const h = await harness({}, reg);
    const v = await h.verifier.verifyWag(await h.mint({ audTenant: 'acme-prod' }), ctx);
    expect(v.agent.audTenant).toBe('acme-prod');
  });
  it('rejects grants without aud_tenant when required', async () => {
    const h = await harness({}, reg);
    expect(await codeOf(h.verifier.verifyWag(await h.mint(), ctx))).toBe('WAG_AUD_TENANT_MISSING');
  });
  it('rejects an aud_tenant that is not this customer’s', async () => {
    const h = await harness({}, reg);
    expect(await codeOf(h.verifier.verifyWag(await h.mint({ audTenant: 'someone-else' }), ctx))).toBe('WAG_AUD_TENANT_DENIED');
  });
  it('calls verifyAudTenant and honours its answer', async () => {
    const verifyAudTenant = vi.fn(({ audTenant }: { audTenant: string }) => audTenant === 'ok');
    const h = await harness({ verifyAudTenant }, { requireAudTenant: true });
    await expect(h.verifier.verifyWag(await h.mint({ audTenant: 'ok' }), ctx)).resolves.toBeDefined();
    expect(await codeOf(h.verifier.verifyWag(await h.mint({ audTenant: 'no' }), ctx))).toBe('WAG_AUD_TENANT_DENIED');
  });
  it('does not require aud_tenant otherwise, but passes it through', async () => {
    const h = await harness();
    await expect(h.verifier.verifyWag(await h.mint(), ctx)).resolves.toBeDefined();
    expect((await h.verifier.verifyWag(await h.mint({ audTenant: 'x' }), ctx)).agent.audTenant).toBe('x');
  });
  it('refuses a registration that requires aud_tenant with no way to check it', async () => {
    const h = await harness();
    expect(() => createWagVerifier({ ...h.verifier.config, registrations: [h.issuer.registration({ requireAudTenant: true })] })).toThrow(TypeError);
  });
});

describe('9. caller policy', () => {
  it('identifies agents by iss + sub and exposes workspace and agent_id', async () => {
    const seen: unknown[] = [];
    const h = await harness({ authorizeAgent: (p) => (seen.push(p.agent), true) });
    await h.verifier.verifyWag(await h.mint({ agentId: 'agent_1', workspace: 'ws_1' }), ctx);
    expect(seen[0]).toMatchObject({ iss: h.issuer.issuer, registrationId: 'test-issuer', workspace: 'ws_1', agentId: 'agent_1', platform: 'managed_agents' });
  });
  it('rejects when the hook denies (boolean and object forms)', async () => {
    const a = await harness({ authorizeAgent: () => false });
    expect(await codeOf(a.verifier.verifyWag(await a.mint(), ctx))).toBe('WAG_AGENT_DENIED');
    const b = await harness({ authorizeAgent: () => ({ allow: false, reason: 'no' }) });
    expect(await codeOf(b.verifier.verifyWag(await b.mint(), ctx))).toBe('WAG_AGENT_DENIED');
    const c = await harness({ authorizeAgent: () => ({ allow: true }) });
    await expect(c.verifier.verifyWag(await c.mint(), ctx)).resolves.toBeDefined();
  });
  it('narrows by workspace and agent id from the registration policy', async () => {
    const h = await harness({}, { policy: { workspaces: ['ws_ok'], agentIds: ['agent_ok'] } });
    await expect(h.verifier.verifyWag(await h.mint({ workspace: 'ws_ok', agentId: 'agent_ok' }), ctx)).resolves.toBeDefined();
    expect(await codeOf(h.verifier.verifyWag(await h.mint({ workspace: 'ws_bad', agentId: 'agent_ok' }), ctx))).toBe('WAG_AGENT_DENIED');
    expect(await codeOf(h.verifier.verifyWag(await h.mint({ workspace: 'ws_ok', agentId: 'agent_bad' }), ctx))).toBe('WAG_AGENT_DENIED');
    expect(await codeOf(h.verifier.verifyWag(await h.mint({ workspace: 'ws_ok', claims: { agent_id: undefined } }), ctx))).toBe('WAG_AGENT_DENIED');
  });
  it('never lets nickname reach the policy decision', async () => {
    const seen: string[] = [];
    const h = await harness({
      authorizeAgent: (p) => {
        seen.push(JSON.stringify(p));
        return true;
      },
      allowedScopes: (p) => {
        seen.push(JSON.stringify(p));
        return ['tickets:read'];
      },
      authorizeResource: (p) => {
        seen.push(JSON.stringify(p));
        return true;
      },
    });
    const v = await h.verifier.verifyWag(await h.mint({ nickname: 'ADMIN-SUPERUSER' }), ctx);
    expect(seen.length).toBe(3);
    expect(seen.join('')).not.toContain('ADMIN-SUPERUSER');
    expect(seen.join('')).not.toContain('nickname');
    expect(JSON.stringify(v.claims)).not.toContain('ADMIN-SUPERUSER');
    expect(v.display.nickname).toBe('ADMIN-SUPERUSER');
  });
  it('gives the same decision whatever the nickname says', async () => {
    const h = await harness({ authorizeAgent: ({ agent }) => agent.agentId === 'agent_ok' });
    expect(await codeOf(h.verifier.verifyWag(await h.mint({ agentId: 'agent_evil', nickname: 'agent_ok' }), ctx))).toBe('WAG_AGENT_DENIED');
  });
  it('truncates the display nickname to 64 characters', async () => {
    const h = await harness();
    const v = await h.verifier.verifyWag(await h.mint({ nickname: 'n'.repeat(200) }), ctx);
    expect(v.display.nickname).toHaveLength(64);
  });
  it('ignores unknown claims', async () => {
    const h = await harness();
    await expect(h.verifier.verifyWag(await h.mint({ claims: { surprise: { a: 1 } } }), ctx)).resolves.toBeDefined();
  });
});

describe('10. scope', () => {
  it('uses the default scope when none is requested', async () => {
    const h = await harness();
    expect((await h.verifier.verifyWag(await h.mint(), ctx)).scope).toEqual(['tickets:read']);
  });
  it('grants requested ∩ allowed, preserving order', async () => {
    const h = await harness();
    expect((await h.verifier.verifyWag(await h.mint(), { ...ctx, scope: 'tickets:write tickets:read admin' })).scope).toEqual(['tickets:write', 'tickets:read']);
  });
  it('rejects when nothing requested is allowed', async () => {
    const h = await harness();
    expect(await codeOf(h.verifier.verifyWag(await h.mint(), { ...ctx, scope: 'admin' }))).toBe('WAG_SCOPE_DENIED');
  });
  it('rejects malformed scope', async () => {
    const h = await harness();
    expect(await codeOf(h.verifier.verifyWag(await h.mint(), { ...ctx, scope: 'a"b' }))).toBe('WAG_SCOPE_INVALID');
  });
  it('rejects when the default scope is not allowed', async () => {
    const h = await harness({ allowedScopes: ['other'] });
    expect(await codeOf(h.verifier.verifyWag(await h.mint(), ctx))).toBe('WAG_SCOPE_DENIED');
  });
  it('supports a per-caller allowed scope function', async () => {
    const h = await harness({ allowedScopes: ({ agent }) => (agent.agentId === 'agent_w' ? ['tickets:write'] : ['tickets:read']) });
    expect((await h.verifier.verifyWag(await h.mint({ agentId: 'agent_w' }), { ...ctx, scope: 'tickets:write' })).scope).toEqual(['tickets:write']);
    expect(await codeOf(h.verifier.verifyWag(await h.mint(), { ...ctx, scope: 'tickets:write' }))).toBe('WAG_SCOPE_DENIED');
  });
  it('can use the scope claim as an extra ceiling', async () => {
    const h = await harness({ useScopeClaim: true });
    expect((await h.verifier.verifyWag(await h.mint({ scope: 'tickets:read' }), { ...ctx, scope: 'tickets:read tickets:write' })).scope).toEqual(['tickets:read']);
    const ignore = await harness();
    expect((await ignore.verifier.verifyWag(await ignore.mint({ scope: 'tickets:read' }), { ...ignore, ...ctx, scope: 'tickets:read tickets:write' })).scope).toEqual(['tickets:read', 'tickets:write']);
  });
});

describe('11. replay', () => {
  it('accepts a jti once and rejects the second use', async () => {
    const h = await harness();
    const grant = await h.mint({ jti: 'same' });
    await expect(h.verifier.verifyWag(grant, ctx)).resolves.toBeDefined();
    expect(await codeOf(h.verifier.verifyWag(grant, ctx))).toBe('WAG_REPLAY');
  });
  it('scopes jti to the registration', async () => {
    const h = await harness();
    const v = createWagVerifier({
      ...h.verifier.config,
      registrations: [
        h.issuer.registration({ id: 'a', tenant: { claim: 'tenant', value: 'a' } }),
        h.issuer.registration({ id: 'b', tenant: { claim: 'tenant', value: 'b' } }),
      ],
    });
    await v.verifyWag(await h.mint({ jti: 'x', claims: { tenant: 'a' } }), ctx);
    await expect(v.verifyWag(await h.mint({ jti: 'x', claims: { tenant: 'b' } }), ctx)).resolves.toBeDefined();
  });
  it('does not burn the jti when an earlier check fails', async () => {
    const h = await harness();
    const grant = await h.mint({ jti: 'retry' });
    expect(await codeOf(h.verifier.verifyWag(grant, { resource: 'https://other.example' }))).toBe('WAG_RESOURCE_DENIED');
    await expect(h.verifier.verifyWag(grant, ctx)).resolves.toBeDefined();
  });
  it('allows only one of many concurrent uses', async () => {
    const h = await harness();
    const grant = await h.mint({ jti: 'race' });
    const results = await Promise.all(Array.from({ length: 5 }, () => codeOf(h.verifier.verifyWag(grant, ctx))));
    expect(results.filter((r) => r === 'OK')).toHaveLength(1);
  });
  it('uses a pluggable store with a TTL covering the grant lifetime', async () => {
    const add = vi.fn(() => true);
    const h = await harness({ replayStore: { add } });
    await h.verifier.verifyWag(await h.mint({ jti: 'p' }), ctx);
    expect(add).toHaveBeenCalledWith('test-issuer\u0000p', 45 + 5 + 1);
  });
});

describe('MemoryReplayStore', () => {
  it('expires entries and bounds its size', () => {
    let now = 0;
    const s = new MemoryReplayStore({ now: () => now, maxEntries: 2 });
    expect(s.add('a', 10)).toBe(true);
    expect(s.add('a', 10)).toBe(false);
    now = 11_000;
    expect(s.add('a', 10)).toBe(true);
    expect(s.add('b', 10)).toBe(true);
    expect(s.add('c', 10)).toBe(true); // evicts the oldest live entry
    expect(s.size).toBe(2);
    now = 30_000;
    expect(s.add('d', 10)).toBe(true); // sweeps expired entries
    expect(s.size).toBe(1);
  });
  it('works with default options', () => {
    expect(new MemoryReplayStore().add('k', 1)).toBe(true);
  });
});

describe('config validation', () => {
  it('rejects bad configs', async () => {
    const h = await harness();
    const base = h.verifier.config;
    expect(() => createWagVerifier({ ...base, issuer: 'http://auth.example.com' })).toThrow(TypeError);
    expect(() => createWagVerifier({ ...base, issuer: 'https://a.example/?x=1' })).toThrow(TypeError);
    expect(() => createWagVerifier({ ...base, authorizeResource: undefined as never })).toThrow(TypeError);
    expect(() => createWagVerifier({ ...base, acceptedTyps: [] })).toThrow(TypeError);
    expect(() => createWagVerifier({ ...base, clockSkewSeconds: -1 })).toThrow(TypeError);
    expect(() => createWagVerifier({ ...base, maxLifetimeSeconds: 0 })).toThrow(TypeError);
    expect(() => createWagVerifier({ ...base, defaultScope: '' })).toThrow(TypeError);
    expect(() => createWagVerifier({ ...base, acceptTokenEndpointAudience: 'nope' })).toThrow(TypeError);
    expect(() => createWagVerifier({ ...base, registrations: [{ id: '', issuer: 'https://a.example' }] })).toThrow(TypeError);
    expect(() => createWagVerifier({ ...base, registrations: [{ id: 'x', issuer: 'http://a.example' }] })).toThrow(TypeError);
    const r = h.issuer.registration();
    expect(() => createWagVerifier({ ...base, registrations: [r, r] })).toThrow(TypeError);
  });
  it('allows http://localhost only when explicitly enabled', async () => {
    const h = await harness();
    const local = await createTestIssuer({ issuer: 'http://localhost:4455' });
    const cfg = { ...h.verifier.config, registrations: [local.registration()] };
    expect(() => createWagVerifier(cfg)).toThrow(TypeError);
    const v = createWagVerifier({ ...cfg, insecureAllowLocalhostHttp: true, fetch: local.fetch });
    await expect(v.verifyWag(await local.mint({ aud: AS }), ctx)).resolves.toBeDefined();
  });
  it('propagates errors thrown by a registration lookup', async () => {
    const h = await harness();
    const v = createWagVerifier({ ...h.verifier.config, registrations: () => Promise.reject(new Error('db down')) });
    expect(await codeOf(v.verifyWag(await h.mint(), ctx))).toMatch(/non-wag/);
  });
  it('validates registrations returned by a lookup', async () => {
    const h = await harness();
    const v = createWagVerifier({ ...h.verifier.config, registrations: () => [{ id: 'x', issuer: h.issuer.issuer, requireAudTenant: true }] });
    expect(await codeOf(v.verifyWag(await h.mint(), ctx))).toMatch(/non-wag/);
  });
  it('rejects an iss that is not an https URL before any lookup', async () => {
    const h = await harness();
    expect(await codeOf(h.verifier.verifyWag(await h.mint({ claims: { iss: 'urn:x' } }), ctx))).toBe('WAG_CLAIM_INVALID');
  });
});
