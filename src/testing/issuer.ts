// SPDX-FileCopyrightText: 2026 Barret Nobel
// SPDX-License-Identifier: MIT

import { CompactSign, SignJWT, base64url, exportJWK, generateKeyPair, importJWK } from 'jose';
import type { JWK, JSONWebKeySet } from 'jose';
import { WAG_JWT_TYP } from '../constants.js';
import type { WagRegistration } from '../types.js';

export interface MintOptions {
  /** Audience: the AS issuer under test. String or array. */
  aud?: string | string[];
  sub?: string;
  scope?: string;
  jti?: string;
  agentId?: string;
  workspace?: string;
  nickname?: string;
  audTenant?: string;
  /** Extra claims. A value of `undefined` removes the claim. */
  claims?: Record<string, unknown>;
  /** Extra header parameters. A value of `undefined` removes the parameter. */
  header?: Record<string, unknown>;
  /** Grant lifetime in seconds (exp - iat). Default 45. */
  lifetimeSeconds?: number;
  /** Clock in ms. Default Date.now(). */
  now?: number;
  /** Deliberately broken variants. */
  expired?: boolean;
  badTyp?: boolean;
  hs256?: boolean;
  algNone?: boolean;
  nbfFuture?: boolean;
  longLived?: boolean;
  jwkInject?: boolean;
  jkuInject?: boolean;
  unknownKid?: boolean;
  badSignature?: boolean;
}

/** Deliberately broken grant variants: CLI flag (kebab-case) to `MintOptions` key. */
export const BREAKAGES = {
  expired: 'expired',
  'bad-typ': 'badTyp',
  hs256: 'hs256',
  'alg-none': 'algNone',
  'nbf-future': 'nbfFuture',
  'long-lived': 'longLived',
  'jwk-inject': 'jwkInject',
  'jku-inject': 'jkuInject',
  'unknown-kid': 'unknownKid',
  'bad-signature': 'badSignature',
} as const satisfies Record<string, keyof MintOptions>;

export interface TestIssuerOptions {
  /** Issuer URL. Default `http://localhost:4455`. */
  issuer?: string;
  kid?: string;
  /** Reuse a key (private JWK) so several processes share one issuer. */
  privateJwk?: JWK;
}

export interface TestIssuer {
  readonly issuer: string;
  readonly kid: string;
  readonly jwks: JSONWebKeySet;
  readonly discovery: { issuer: string; jwks_uri: string };
  exportPrivateJwk(): JWK;
  /** Mint a grant (optionally broken on purpose). */
  mint(opts?: MintOptions): Promise<string>;
  /** A registration for this issuer, ready for `createWagVerifier`. */
  registration(overrides?: Partial<WagRegistration>): WagRegistration;
  /** Web handler serving `/.well-known/openid-configuration` and `/jwks.json`. */
  handler(request: Request): Promise<Response>;
  /** `fetch` replacement that serves the issuer's documents in-process (no sockets). */
  fetch: typeof fetch;
  /** Replace the signing key (simulates rotation). The old key is dropped. */
  rotate(kid?: string): Promise<void>;
  /** Serve over HTTP on localhost (Node only). */
  listen(port: number): Promise<{ url: string; close(): Promise<void> }>;
}

const b64u = (s: string): string => base64url.encode(s);

export async function createTestIssuer(options: TestIssuerOptions = {}): Promise<TestIssuer> {
  const issuer = (options.issuer ?? 'http://localhost:4455').replace(/\/$/, '');
  let kid = options.kid ?? 'test-key-1';
  let privateJwk: JWK;
  let publicJwk: JWK;

  const setKey = async (priv?: JWK): Promise<void> => {
    if (priv) {
      privateJwk = { ...priv, kid, alg: 'ES256', use: 'sig' };
      const pub = { ...privateJwk };
      delete pub.d;
      publicJwk = pub;
      return;
    }
    const pair = await generateKeyPair('ES256', { extractable: true });
    privateJwk = { ...(await exportJWK(pair.privateKey)), kid, alg: 'ES256', use: 'sig' };
    publicJwk = { ...(await exportJWK(pair.publicKey)), kid, alg: 'ES256', use: 'sig' };
  };
  await setKey(options.privateJwk);

  const host = new URL(issuer).host;
  const jwksUrl = `${issuer}/jwks.json`;

  const issuerObj: TestIssuer = {
    issuer,
    get kid() {
      return kid;
    },
    get jwks() {
      return { keys: [publicJwk] };
    },
    get discovery() {
      return { issuer, jwks_uri: jwksUrl };
    },
    exportPrivateJwk: () => ({ ...privateJwk }),
    registration: (overrides = {}) => ({ id: 'test-issuer', issuer, ...overrides }),
    async rotate(newKid) {
      kid = newKid ?? `${kid}-r`;
      await setKey();
    },
    async handler(request) {
      const url = new URL(request.url);
      const json = (body: unknown): Response =>
        new Response(JSON.stringify(body), { headers: { 'content-type': 'application/json' } });
      if (url.href === `${issuer}/.well-known/openid-configuration`) return json(issuerObj.discovery);
      if (url.href === jwksUrl) return json(issuerObj.jwks);
      return new Response('not found', { status: 404 });
    },
    fetch: ((input: RequestInfo | URL, init?: RequestInit) =>
      issuerObj.handler(new Request(input, init))) as typeof fetch,
    async listen(port) {
      const { createServer } = await import('node:http');
      const origin = new URL(issuer).origin;
      const server = createServer((req, res) => {
        // Documents advertise the configured issuer URL regardless of the Host header.
        issuerObj
          .handler(new Request(new URL(req.url ?? '/', origin)))
          .then(async (r) => {
            res.writeHead(r.status, Object.fromEntries(r.headers));
            res.end(await r.text());
          })
          .catch(() => {
            res.writeHead(500).end();
          });
      });
      await new Promise<void>((ok, bad) => server.once('error', bad).listen(port, '127.0.0.1', ok));
      return {
        url: `http://localhost:${port}`,
        close: () => new Promise<void>((ok) => server.close(() => ok())),
      };
    },
    async mint(o = {}) {
      const now = Math.floor((o.now ?? Date.now()) / 1000);
      let iat = now;
      let lifetime = o.lifetimeSeconds ?? 45;
      if (o.expired) iat = now - 120;
      if (o.longLived) lifetime = 3600;
      let nbf = iat - 15;
      if (o.nbfFuture) nbf = now + 30;
      const agentId = o.agentId ?? 'agent_test';
      const claims: Record<string, unknown> = {
        iss: issuer,
        sub: o.sub ?? `wimse://${host}/issuers/test/agent/${agentId}`,
        aud: o.aud ?? 'http://localhost:8787',
        iat,
        nbf,
        exp: iat + lifetime,
        jti: o.jti ?? crypto.randomUUID(),
        tenant: 'test',
        workspace: o.workspace ?? 'wrkspc_test',
        agent_id: agentId,
        nickname: o.nickname ?? 'Test agent',
        platform: 'managed_agents',
        ...(o.scope ? { scope: o.scope } : {}),
        ...(o.audTenant ? { aud_tenant: o.audTenant } : {}),
      };
      for (const [k, v] of Object.entries(o.claims ?? {})) {
        if (v === undefined) delete claims[k];
        else claims[k] = v;
      }
      const header: Record<string, unknown> = {
        alg: 'ES256',
        typ: o.badTyp ? 'JWT' : WAG_JWT_TYP,
        kid: o.unknownKid ? 'unknown-kid' : kid,
      };
      for (const [k, v] of Object.entries(o.header ?? {})) {
        if (v === undefined) delete header[k];
        else header[k] = v;
      }

      if (o.algNone) {
        return `${b64u(JSON.stringify({ ...header, alg: 'none' }))}.${b64u(JSON.stringify(claims))}.`;
      }
      if (o.hs256) {
        // Key-confusion attack: HMAC-sign using the issuer's public key material as the secret.
        const secret = new TextEncoder().encode(JSON.stringify(publicJwk));
        return new SignJWT(claims).setProtectedHeader({ ...header, alg: 'HS256' } as never).sign(secret);
      }
      let signKey = await importJWK(privateJwk, 'ES256');
      if (o.jwkInject || o.jkuInject) {
        const attacker = await generateKeyPair('ES256', { extractable: true });
        signKey = attacker.privateKey;
        if (o.jwkInject) header['jwk'] = await exportJWK(attacker.publicKey);
        if (o.jkuInject) header['jku'] = 'https://attacker.invalid/jwks.json';
      }
      const jws = await new CompactSign(new TextEncoder().encode(JSON.stringify(claims)))
        .setProtectedHeader(header as { alg: string })
        .sign(signKey);
      if (o.badSignature) {
        // Flip a character in the middle of the signature (the last base64url char has unused bits).
        const i = jws.length - 20;
        return `${jws.slice(0, i)}${jws[i] === 'A' ? 'B' : 'A'}${jws.slice(i + 1)}`;
      }
      return jws;
    },
  };
  return issuerObj;
}
