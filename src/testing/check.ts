// SPDX-FileCopyrightText: 2026 Barret Nobel
// SPDX-License-Identifier: MIT

import { WAG_GRANT_TYPE } from '../constants.js';
import { createTestIssuer } from './issuer.js';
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

  const post = async (assertion: string, extra: Record<string, string> = {}): Promise<Reply> => {
    const params = new URLSearchParams({ grant_type: WAG_GRANT_TYPE, assertion, resource: o.resource });
    for (const [k, v] of Object.entries(extra)) params.set(k, v);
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

  interface Case {
    step: number;
    name: string;
    grant?: MintOptions;
    extra?: Record<string, string>;
    error: string;
    actor: 'platform' | 'AS admin' | 'either';
  }
  const cases: Case[] = [
    { step: 1, name: 'wrong typ is rejected', grant: { badTyp: true }, error: 'invalid_grant', actor: 'platform' },
    { step: 3, name: 'jwk header injection is not trusted', grant: { jwkInject: true }, error: 'invalid_grant', actor: 'either' },
    { step: 3, name: 'jku header injection is not trusted', grant: { jkuInject: true }, error: 'invalid_grant', actor: 'either' },
    { step: 3, name: 'unknown kid is rejected', grant: { unknownKid: true }, error: 'invalid_grant', actor: 'either' },
    { step: 4, name: 'alg none is rejected', grant: { algNone: true }, error: 'invalid_grant', actor: 'either' },
    { step: 4, name: 'HS256 key confusion is rejected', grant: { hs256: true }, error: 'invalid_grant', actor: 'either' },
    { step: 4, name: 'bad signature is rejected', grant: { badSignature: true }, error: 'invalid_grant', actor: 'either' },
    { step: 5, name: 'wrong audience is rejected', grant: { aud: 'https://not-this-as.invalid' }, error: 'invalid_grant', actor: 'platform' },
    { step: 5, name: 'aud array with two items is rejected', grant: { aud: [aud, 'https://other.invalid'] }, error: 'invalid_grant', actor: 'platform' },
    { step: 6, name: 'expired grant is rejected', grant: { expired: true }, error: 'invalid_grant', actor: 'platform' },
    { step: 6, name: 'nbf in the future is rejected', grant: { nbfFuture: true }, error: 'invalid_grant', actor: 'platform' },
    { step: 6, name: 'over-long lifetime is rejected', grant: { longLived: true }, error: 'invalid_grant', actor: 'platform' },
  ];
  if (o.forbiddenResource) {
    cases.push({ step: 7, name: 'resource the customer may not use is rejected', extra: { resource: o.forbiddenResource }, error: 'invalid_target', actor: 'AS admin' });
  }
  if (o.forbiddenScope) {
    cases.push({ step: 10, name: 'scope the caller may not have is rejected', extra: { scope: o.forbiddenScope }, error: 'invalid_scope', actor: 'AS admin' });
  }
  for (const c of cases) {
    await safe(c.step, c.name, async () => expectError(c.step, c.name, await post(await mint(c.grant), c.extra), c.error, c.actor));
  }
  await safe(2, 'unregistered issuer is rejected', async () => {
    const stranger = await createTestIssuer({ issuer: 'https://unregistered.invalid/issuers/stranger' });
    await expectError(2, 'unregistered issuer is rejected', await post(await stranger.mint({ aud })), 'invalid_grant', 'AS admin');
  });
  await safe(11, 'replayed jti is rejected', async () => {
    const grant = await mint({ jti: `replay-${crypto.randomUUID()}` });
    const first = await post(grant);
    if (first.status !== 200) return record(11, 'replayed jti is rejected', false, `first use failed with ${first.status}`);
    await expectError(11, 'replayed jti is rejected', await post(grant), 'invalid_grant', 'platform');
  });
  return results.sort((a, b) => a.step - b.step);
}
