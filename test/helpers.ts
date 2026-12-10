// SPDX-FileCopyrightText: 2026 Barret Nobel
// SPDX-License-Identifier: MIT

import { vi } from 'vitest';
import { createWagVerifier, WAG_GRANT_TYPE } from '../src/index.js';
import type { WagRegistration, WagVerifierConfig } from '../src/index.js';
import { createTestIssuer } from '../src/testing/index.js';
import type { MintOptions, TestIssuer } from '../src/testing/index.js';

export const AS = 'https://auth.example.com';
export const RESOURCE = 'https://mcp.example.com/mcp';

export interface Harness {
  issuer: TestIssuer;
  fetchMock: ReturnType<typeof vi.fn>;
  verifier: ReturnType<typeof createWagVerifier>;
  clock: { now: number };
  mint: (o?: MintOptions) => Promise<string>;
  tokenRequest: (assertion: string, extra?: Record<string, string>) => Promise<Response>;
}

export async function harness(
  over: Partial<WagVerifierConfig> = {},
  reg: Partial<WagRegistration> = {},
): Promise<Harness> {
  const issuer = await createTestIssuer({ issuer: 'https://identity.example.com/issuers/iss_test' });
  const fetchMock = vi.fn((...args: Parameters<typeof fetch>) => issuer.fetch(...args));
  const clock = { now: Date.now() };
  const verifier = createWagVerifier({
    issuer: AS,
    registrations: [issuer.registration(reg)],
    authorizeResource: ({ resource }) => resource === RESOURCE,
    defaultScope: 'tickets:read',
    allowedScopes: ['tickets:read', 'tickets:write'],
    fetch: fetchMock as unknown as typeof fetch,
    now: () => clock.now,
    issueAccessToken: ({ resource, scope }) => ({
      access_token: `at-${resource}-${scope.join('+')}`,
      expires_in: 300,
    }),
    ...over,
  });
  const mint = (o: MintOptions = {}): Promise<string> => issuer.mint({ aud: AS, now: clock.now, ...o });
  const tokenRequest = (assertion: string, extra: Record<string, string> = {}): Promise<Response> =>
    verifier.handleTokenRequest(
      new Request(`${AS}/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: WAG_GRANT_TYPE,
          assertion,
          resource: RESOURCE,
          ...extra,
        }),
      }),
    );
  return { issuer, fetchMock, verifier, clock, mint, tokenRequest };
}

export async function codeOf(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    return (e as { code?: string }).code ?? `non-wag: ${String(e)}`;
  }
  return 'OK';
}
