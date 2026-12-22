// SPDX-FileCopyrightText: 2026 Barret Nobel
// SPDX-License-Identifier: MIT

import type { JSONWebKeySet, JWK } from 'jose';
import type { WagError } from './errors.js';

type MaybePromise<T> = T | Promise<T>;

export type { JSONWebKeySet, JWK };

/** Where an issuer's signing keys come from. Keys are never taken from the assertion. */
export type WagKeySource =
  | { type: 'jwks'; jwks: JSONWebKeySet }
  | { type: 'jwks_uri'; uri: string }
  | { type: 'discovery' };

/** One registered Workload Identity Provider (typically one per customer). */
export interface WagRegistration {
  /** Stable identifier. Replay state and key caches are scoped to it. */
  id: string;
  /** Exact `iss` string of the grants. https, no query or fragment. */
  issuer: string;
  /** If set, the assertion must carry `claim` with exactly `value`. The claim name is not fixed by the draft. */
  tenant?: { claim: string; value: string };
  /** Defaults to `{ type: 'discovery' }` (`<issuer>/.well-known/openid-configuration`, then `jwks_uri`). */
  keys?: WagKeySource;
  /** Override the verifier-wide algorithm allowlist for this issuer. */
  allowedAlgs?: string[];
  /** Reject grants without `aud_tenant`. Needs `audTenants` or a `verifyAudTenant` callback. */
  requireAudTenant?: boolean;
  /** `aud_tenant` values that belong to this customer. */
  audTenants?: string[];
  /** Built-in narrowing by workspace and agent id, applied before `authorizeAgent`. */
  policy?: { workspaces?: string[]; agentIds?: string[] };
  /** Opaque value passed back to your callbacks (for example your customer record id). */
  data?: unknown;
}

/** Agent identity. Only `iss` + `sub` identifies an agent, and only within `registrationId`. */
export interface WagAgent {
  iss: string;
  sub: string;
  registrationId: string;
  workspace?: string;
  agentId?: string;
  tenant?: string;
  platform?: string;
  audTenant?: string;
}

export interface VerifiedWag {
  agent: WagAgent;
  registration: WagRegistration;
  /** Granted scope: a subset of requested ∩ allowed, or the default. */
  scope: string[];
  resource?: string;
  jti: string;
  /** Grant expiry, seconds since epoch. */
  expiresAt: number;
  /** All verified claims except `nickname`. */
  claims: Readonly<Record<string, unknown>>;
  /** Display-only data. Never use for authorization. */
  display: { nickname?: string };
}

export interface VerifyContext {
  /** The RFC 8707 `resource` request parameter. */
  resource?: string;
  /** The `scope` request parameter (space separated). Absent means the default scope. */
  scope?: string;
  /** Override the clock, milliseconds since epoch. */
  now?: number;
}

export interface ReplayStore {
  /**
   * Atomically record `key` for `ttlSeconds`. Resolve `true` if it was new, `false` if it was
   * already present. In Redis: `SET key 1 NX EX ttl`.
   */
  add(key: string, ttlSeconds: number): MaybePromise<boolean>;
}

export type PolicyDecision = boolean | { allow: boolean; reason?: string };

export interface PolicyContext {
  agent: WagAgent;
  registration: WagRegistration;
  resource?: string;
  /** Scope after intersecting with the allowed set. */
  scope: string[];
}

export interface IssueAccessTokenParams {
  agent: WagAgent;
  registration: WagRegistration;
  scope: string[];
  resource?: string;
  claims: Readonly<Record<string, unknown>>;
}

export interface IssuedToken {
  access_token: string;
  /** Lifetime in seconds. Required. */
  expires_in: number;
  /** Optional narrower scope than granted. Defaults to the granted scope. */
  scope?: string[] | string;
}

export interface WagVerifierConfig {
  /** This authorization server's issuer identifier. Grants must name it in `aud`. */
  issuer: string;
  /** Registered issuers, or a lookup by `iss` (called before any key fetch). */
  registrations: WagRegistration[] | ((iss: string) => MaybePromise<WagRegistration[]>);
  /** Step 7: may this customer use `resource`? Required, there is no safe default. */
  authorizeResource: (p: {
    resource: string;
    agent: WagAgent;
    registration: WagRegistration;
  }) => MaybePromise<boolean>;
  /** Scope used when the request has none. */
  defaultScope: string | string[];
  /** Scope this AS may grant. Defaults to `defaultScope`. */
  allowedScopes?: string[] | ((p: PolicyContext) => MaybePromise<string[]>);
  /** Step 9: caller policy. Receives no `nickname`. */
  authorizeAgent?: (p: PolicyContext) => MaybePromise<PolicyDecision>;
  /** Step 8: confirm that `audTenant` belongs to the customer behind `registration`. */
  verifyAudTenant?: (p: {
    audTenant: string;
    agent: WagAgent;
    registration: WagRegistration;
  }) => MaybePromise<boolean>;
  /**
   * Accepted `typ` header values, compared as media types (RFC 7515 section 4.1.9). Default
   * `['oauth-wag+jwt', 'tailwag+jwt']`; the second is deprecated. Widen only for known platform behaviour.
   */
  acceptedTyps?: string[];
  /** Signature algorithm allowlist. Default `['ES256']`. `none` and HMAC are refused at construction. */
  allowedAlgs?: string[];
  /** Also accept the token endpoint URL as `aud` (opt-in, exact match). */
  acceptTokenEndpointAudience?: string;
  /** Default 5. */
  clockSkewSeconds?: number;
  /** Max `exp - iat`. Default 60. */
  maxLifetimeSeconds?: number;
  /** Reject token requests without `resource` (invalid_target). Default true. */
  requireResource?: boolean;
  /** Include the `scope` claim of the grant as an extra ceiling. Default false. */
  useScopeClaim?: boolean;
  replayStore?: ReplayStore;
  keyCache?: { ttlSeconds?: number; minRefreshIntervalSeconds?: number; fetchTimeoutMs?: number };
  fetch?: typeof fetch;
  /** Clock in ms. Tests only. */
  now?: () => number;
  /** DEVELOPMENT ONLY: allow `http://localhost` issuers and key URLs. */
  insecureAllowLocalhostHttp?: boolean;
  /** Mint the access token. Must restrict its audience to `resource`. Never return a refresh token. */
  issueAccessToken?: (p: IssueAccessTokenParams) => MaybePromise<IssuedToken>;
  /** Link shown to callers as `error_uri`. */
  errorUri?: string;
  /** Called for every rejected token request, with the typed error. Log it, do not return it. */
  onReject?: (error: WagError, request: Request) => void;
  /** Called for unexpected failures (throwing callbacks). */
  onError?: (error: unknown, request: Request) => void;
}

export interface TokenResponseBody {
  access_token: string;
  token_type: 'Bearer';
  expires_in: number;
  scope: string;
}

export interface WagVerifier {
  readonly config: Readonly<WagVerifierConfig>;
  verifyWag(assertion: string, ctx?: VerifyContext): Promise<VerifiedWag>;
  handleTokenRequest(request: Request): Promise<Response>;
}
