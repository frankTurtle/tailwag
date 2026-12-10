// SPDX-FileCopyrightText: 2026 Barret Nobel
// SPDX-License-Identifier: MIT

/**
 * Typed internal error codes. These are for logging and metrics. They are never sent to the
 * caller: the HTTP response only carries the generic OAuth error and a description of who must act.
 */
export type WagErrorCode =
  | 'WAG_ASSERTION_MALFORMED'
  | 'WAG_TYP_INVALID'
  | 'WAG_ISSUER_UNKNOWN'
  | 'WAG_ISSUER_AMBIGUOUS'
  | 'WAG_TENANT_MISMATCH'
  | 'WAG_KEYS_UNAVAILABLE'
  | 'WAG_KID_MISSING'
  | 'WAG_KID_UNKNOWN'
  | 'WAG_ALG_NOT_ALLOWED'
  | 'WAG_ALG_MISMATCH'
  | 'WAG_SIGNATURE_INVALID'
  | 'WAG_CLAIM_INVALID'
  | 'WAG_AUD_INVALID'
  | 'WAG_EXPIRED'
  | 'WAG_NOT_YET_VALID'
  | 'WAG_LIFETIME_EXCEEDED'
  | 'WAG_RESOURCE_MISSING'
  | 'WAG_RESOURCE_INVALID'
  | 'WAG_RESOURCE_DENIED'
  | 'WAG_AUD_TENANT_MISSING'
  | 'WAG_AUD_TENANT_DENIED'
  | 'WAG_AGENT_DENIED'
  | 'WAG_SCOPE_INVALID'
  | 'WAG_SCOPE_DENIED'
  | 'WAG_REPLAY'
  | 'WAG_REQUEST_INVALID'
  | 'WAG_UNSUPPORTED_GRANT_TYPE'
  | 'WAG_METHOD_NOT_ALLOWED'
  | 'WAG_TOKEN_ISSUANCE_FAILED';

export type OAuthErrorCode =
  | 'invalid_request'
  | 'invalid_grant'
  | 'invalid_scope'
  | 'invalid_target'
  | 'unsupported_grant_type'
  | 'server_error';

/** Who has to act to fix the problem. Shown to the caller in `error_description`. */
export type WagActor = 'AS admin' | 'platform';

interface Mapping {
  error: OAuthErrorCode;
  status: number;
  actor: WagActor;
  message: string;
}

/** Same text for every trust or permission failure, so a caller cannot probe registrations. */
const ADMIN_TRUST =
  'The grant was not accepted: the issuer or agent is not trusted or not permitted by this authorization server.';

const M = (error: OAuthErrorCode, actor: WagActor, message: string, status = 400): Mapping => ({
  error,
  status,
  actor,
  message,
});

const MAPPINGS: Record<WagErrorCode, Mapping> = {
  WAG_ASSERTION_MALFORMED: M('invalid_grant', 'platform', 'The assertion is not a well-formed grant.'),
  WAG_TYP_INVALID: M('invalid_grant', 'platform', 'The assertion header typ is not accepted.'),
  WAG_ISSUER_UNKNOWN: M('invalid_grant', 'AS admin', ADMIN_TRUST),
  WAG_ISSUER_AMBIGUOUS: M('invalid_grant', 'AS admin', ADMIN_TRUST),
  WAG_TENANT_MISMATCH: M('invalid_grant', 'AS admin', ADMIN_TRUST),
  WAG_AUD_TENANT_MISSING: M('invalid_grant', 'AS admin', ADMIN_TRUST),
  WAG_AUD_TENANT_DENIED: M('invalid_grant', 'AS admin', ADMIN_TRUST),
  WAG_AGENT_DENIED: M('invalid_grant', 'AS admin', ADMIN_TRUST),
  WAG_KEYS_UNAVAILABLE: M(
    'server_error',
    'AS admin',
    'The issuer signing keys could not be retrieved right now.',
    503,
  ),
  WAG_KID_MISSING: M('invalid_grant', 'platform', 'The assertion signature could not be verified.'),
  WAG_KID_UNKNOWN: M('invalid_grant', 'platform', 'The assertion signature could not be verified.'),
  WAG_ALG_NOT_ALLOWED: M('invalid_grant', 'platform', 'The assertion signature could not be verified.'),
  WAG_ALG_MISMATCH: M('invalid_grant', 'platform', 'The assertion signature could not be verified.'),
  WAG_SIGNATURE_INVALID: M('invalid_grant', 'platform', 'The assertion signature could not be verified.'),
  WAG_CLAIM_INVALID: M('invalid_grant', 'platform', 'A required claim is missing or invalid.'),
  WAG_AUD_INVALID: M(
    'invalid_grant',
    'platform',
    'The aud claim must be exactly the authorization server issuer identifier.',
  ),
  WAG_EXPIRED: M('invalid_grant', 'platform', 'The assertion has expired.'),
  WAG_NOT_YET_VALID: M('invalid_grant', 'platform', 'The assertion is not yet valid.'),
  WAG_LIFETIME_EXCEEDED: M('invalid_grant', 'platform', 'The assertion lifetime is longer than allowed.'),
  WAG_REPLAY: M('invalid_grant', 'platform', 'The assertion has already been used.'),
  WAG_RESOURCE_MISSING: M('invalid_target', 'platform', 'The resource parameter is required.'),
  WAG_RESOURCE_INVALID: M(
    'invalid_target',
    'platform',
    'The resource parameter must be a single absolute URI without a fragment.',
  ),
  WAG_RESOURCE_DENIED: M('invalid_target', 'AS admin', 'The requested resource is not permitted for this grant.'),
  WAG_SCOPE_INVALID: M('invalid_request', 'platform', 'The scope parameter is malformed.'),
  WAG_SCOPE_DENIED: M('invalid_scope', 'AS admin', 'None of the requested scope is permitted for this grant.'),
  WAG_REQUEST_INVALID: M('invalid_request', 'platform', 'The token request is malformed.'),
  WAG_UNSUPPORTED_GRANT_TYPE: M(
    'unsupported_grant_type',
    'platform',
    'Only the JWT bearer grant type is supported.',
  ),
  WAG_METHOD_NOT_ALLOWED: M('invalid_request', 'platform', 'The token endpoint only accepts POST.', 405),
  WAG_TOKEN_ISSUANCE_FAILED: M('server_error', 'AS admin', 'The access token could not be issued.', 500),
};

/** Non-secret facts about the failing grant, for server-side logs only. */
export interface WagErrorContext {
  iss?: string;
  sub?: string;
  registrationId?: string;
  jti?: string;
  resource?: string;
}

export class WagError extends Error {
  override readonly name = 'WagError';
  readonly code: WagErrorCode;
  readonly detail?: string;
  readonly context: WagErrorContext;

  constructor(code: WagErrorCode, detail?: string, context: WagErrorContext = {}) {
    super(detail ? `${code}: ${detail}` : code);
    this.code = code;
    this.detail = detail;
    this.context = context;
  }

  /** HTTP status for the token endpoint response. */
  get status(): number {
    return MAPPINGS[this.code].status;
  }

  /** Which party has to act, as shown to the caller. */
  get actor(): WagActor {
    return MAPPINGS[this.code].actor;
  }

  /** Standard OAuth error body. Never contains the internal code or registration details. */
  toOAuthBody(errorUri?: string): { error: OAuthErrorCode; error_description: string; error_uri?: string } {
    const m = MAPPINGS[this.code];
    return {
      error: m.error,
      error_description: `${m.message} Action required by the ${m.actor}.`,
      ...(errorUri ? { error_uri: errorUri } : {}),
    };
  }
}
