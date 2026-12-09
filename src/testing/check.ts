import { WAG_GRANT_TYPE } from '../constants.js';
import type { MintOptions, TestIssuer } from './issuer.js';

export interface CheckOptions {
  tokenEndpoint: string;
  /** Issuer under which the tested AS trusts our test key (the local test issuer). */
  issuer: TestIssuer;
  /** The AS issuer identifier, used as `aud`. Defaults to the token endpoint origin. */
  aud?: string;
  resource: string;
  /** Scope to request in the happy path. Absent: the AS default. */
  scope?: string;
  /** A scope the AS should refuse; enables the invalid_scope check. */
  forbiddenScope?: string;
  /** A resource the AS should refuse; enables the invalid_target check. */
  forbiddenResource?: string;
  fetch?: typeof fetch;
}

export interface CheckResult {
  step: number;
  name: string;
  pass: boolean;
  detail: string;
}

interface Reply {
  status: number;
  json: Record<string, unknown> | undefined;
  headers: Headers;
}

const OAUTH_ERRORS = new Set(['invalid_request', 'invalid_grant', 'invalid_scope', 'invalid_target', 'unsupported_grant_type', 'server_error']);

/**
 * Conformance tester for someone else's authorization server. Mints grants (some deliberately
 * broken) with the test issuer, posts them to `tokenEndpoint`, and reports pass/fail per
 * verification rule. The AS must already trust `issuer` (register the test issuer first).
 */
export async function runChecks(o: CheckOptions): Promise<CheckResult[]> {
  const doFetch = o.fetch ?? fetch;
  const aud = o.aud ?? new URL(o.tokenEndpoint).origin;
  const results: CheckResult[] = [];

  const post = async (assertion: string, extra: Record<string, string | undefined> = {}): Promise<Reply> => {
    const params = new URLSearchParams({ grant_type: WAG_GRANT_TYPE, assertion, resource: o.resource });
    for (const [k, v] of Object.entries(extra)) {
      if (v === undefined) params.delete(k);
      else params.set(k, v);
    }
    const res = await doFetch(o.tokenEndpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: params,
    });
    const text = await res.text();
    let json: Record<string, unknown> | undefined;
    try {
      json = JSON.parse(text) as Record<string, unknown>;
    } catch {
      json = undefined;
    }
    return { status: res.status, json, headers: res.headers };
  };

  const mint = (opts: MintOptions = {}): Promise<string> =>
    o.issuer.mint({ aud, ...(o.scope ? { scope: o.scope } : {}), ...opts });

  const record = (step: number, name: string, pass: boolean, detail: string): void => {
    results.push({ step, name, pass, detail });
  };

  /** A rejected grant must be a 4xx OAuth JSON error with the expected code and an actor. */
  const expectError = async (step: number, name: string, reply: Reply, error: string, actor: 'platform' | 'AS admin' | 'either'): Promise<void> => {
    const e = reply.json?.['error'];
    const d = reply.json?.['error_description'];
    const problems: string[] = [];
    if (reply.status < 400 || reply.status >= 500) problems.push(`status ${reply.status}`);
    if (typeof e !== 'string' || !OAUTH_ERRORS.has(e)) problems.push(`error ${String(e)} is not a standard OAuth error`);
    else if (e !== error) problems.push(`error ${e}, expected ${error}`);
    if (typeof d !== 'string' || !/AS admin|platform/.test(d)) problems.push('error_description does not say who must act (AS admin / platform)');
    else if (actor !== 'either' && !d.includes(actor)) problems.push(`error_description should name ${actor}`);
    if (reply.json && 'access_token' in reply.json) problems.push('an access token was issued');
    record(step, name, problems.length === 0, problems.length ? problems.join('; ') : `${reply.status} ${error}`);
  };

  const safe = async (step: number, name: string, fn: () => Promise<void>): Promise<void> => {
    try {
      await fn();
    } catch (err) {
      record(step, name, false, `request failed: ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  await safe(0, 'valid grant is accepted', async () => {
    const r = await post(await mint());
    const j = r.json ?? {};
    const problems: string[] = [];
    if (r.status !== 200) problems.push(`status ${r.status} ${String(j['error'] ?? '')} ${String(j['error_description'] ?? '')}`.trim());
    else {
      if (typeof j['access_token'] !== 'string') problems.push('no access_token');
      if (String(j['token_type']).toLowerCase() !== 'bearer') problems.push('token_type is not Bearer');
      if (!Number.isInteger(j['expires_in'])) problems.push('expires_in is missing or not an integer');
      if ('refresh_token' in j) problems.push('refresh_token must never be returned');
      if (!(r.headers.get('cache-control') ?? '').includes('no-store')) problems.push('missing Cache-Control: no-store');
    }
    record(0, 'valid grant is accepted, with expires_in, no refresh_token', problems.length === 0, problems.join('; ') || '200 Bearer');
  });

  await safe(1, 'wrong typ is rejected', async () => expectError(1, 'wrong typ is rejected', await post(await mint({ badTyp: true })), 'invalid_grant', 'platform'));
  await safe(2, 'unregistered issuer is rejected', async () => {
    const { createTestIssuer } = await import('./issuer.js');
    const stranger = await createTestIssuer({ issuer: 'https://unregistered.invalid/issuers/stranger' });
    await expectError(2, 'unregistered issuer is rejected', await post(await stranger.mint({ aud })), 'invalid_grant', 'AS admin');
  });
  await safe(4, 'alg none is rejected', async () => expectError(4, 'alg none is rejected', await post(await mint({ algNone: true })), 'invalid_grant', 'either'));
  await safe(4, 'HS256 key confusion is rejected', async () => expectError(4, 'HS256 key confusion is rejected', await post(await mint({ hs256: true })), 'invalid_grant', 'either'));
  await safe(4, 'bad signature is rejected', async () => expectError(4, 'bad signature is rejected', await post(await mint({ badSignature: true })), 'invalid_grant', 'either'));
  await safe(3, 'jwk header injection is not trusted', async () => expectError(3, 'jwk header injection is not trusted', await post(await mint({ jwkInject: true })), 'invalid_grant', 'either'));
  await safe(3, 'jku header injection is not trusted', async () => expectError(3, 'jku header injection is not trusted', await post(await mint({ jkuInject: true })), 'invalid_grant', 'either'));
  await safe(3, 'unknown kid is rejected', async () => expectError(3, 'unknown kid is rejected', await post(await mint({ unknownKid: true })), 'invalid_grant', 'either'));
  await safe(5, 'wrong audience is rejected', async () => expectError(5, 'wrong audience is rejected', await post(await mint({ aud: 'https://not-this-as.invalid' })), 'invalid_grant', 'platform'));
  await safe(5, 'aud array with two items is rejected', async () => expectError(5, 'aud array with two items is rejected', await post(await mint({ aud: [aud, 'https://other.invalid'] })), 'invalid_grant', 'platform'));
  await safe(6, 'expired grant is rejected', async () => expectError(6, 'expired grant is rejected', await post(await mint({ expired: true })), 'invalid_grant', 'platform'));
  await safe(6, 'nbf in the future is rejected', async () => expectError(6, 'nbf in the future is rejected', await post(await mint({ nbfFuture: true })), 'invalid_grant', 'platform'));
  await safe(6, 'over-long lifetime is rejected', async () => expectError(6, 'over-long lifetime is rejected', await post(await mint({ longLived: true })), 'invalid_grant', 'platform'));
  if (o.forbiddenResource) {
    const forbidden = o.forbiddenResource;
    await safe(7, 'resource the customer may not use is rejected', async () => expectError(7, 'resource the customer may not use is rejected', await post(await mint(), { resource: forbidden }), 'invalid_target', 'AS admin'));
  }
  if (o.forbiddenScope) {
    const forbidden = o.forbiddenScope;
    await safe(10, 'scope the caller may not have is rejected', async () => expectError(10, 'scope the caller may not have is rejected', await post(await mint(), { scope: forbidden }), 'invalid_scope', 'AS admin'));
  }
  await safe(11, 'replayed jti is rejected', async () => {
    const grant = await mint({ jti: `replay-${crypto.randomUUID()}` });
    const first = await post(grant);
    if (first.status !== 200) return record(11, 'replayed jti is rejected', false, `first use failed with ${first.status}`);
    await expectError(11, 'replayed jti is rejected', await post(grant), 'invalid_grant', 'platform');
  });
  return results.sort((a, b) => a.step - b.step);
}
