// SPDX-FileCopyrightText: 2026 Barret Nobel
// SPDX-License-Identifier: MIT

/** JWT bearer grant type (RFC 7523). */
export const WAG_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
/** Authorization grant profile identifier advertised in AS metadata. */
export const WAG_GRANT_PROFILE = 'urn:ietf:params:oauth:grant-profile:wag';
/** Token type identifier registered by the draft. */
export const WAG_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:wag';
/** Required JOSE `typ` header value of a grant. */
export const WAG_JWT_TYP = 'oauth-wag+jwt';
/** The draft revision this package implements. */
export const WAG_DRAFT = 'draft-carleton-workload-authz-grant-02';

export const DEFAULTS = {
  clockSkewSeconds: 5,
  maxLifetimeSeconds: 60,
  keyCacheTtlSeconds: 300,
  keyMinRefreshIntervalSeconds: 30,
  keyFetchTimeoutMs: 5000,
  maxAssertionBytes: 16 * 1024,
  maxRequestBytes: 64 * 1024,
  maxJwksBytes: 256 * 1024,
} as const;
