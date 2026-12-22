// SPDX-FileCopyrightText: 2026 Barret Nobel
// SPDX-License-Identifier: MIT

import { compactVerify, decodeJwt, decodeProtectedHeader, importJWK } from 'jose';
import type { JWTPayload } from 'jose';
import { DEFAULTS, WAG_JWT_TYP, WAG_JWT_TYP_LEGACY } from './constants.js';
import { WagError } from './errors.js';
import type { WagErrorCode, WagErrorContext } from './errors.js';
import { isAllowedUrl, KeyResolver } from './keys.js';
import { MemoryReplayStore } from './replay.js';
import type {
  PolicyDecision,
  VerifiedWag,
  VerifyContext,
  WagAgent,
  WagRegistration,
  WagVerifierConfig,
} from './types.js';

const FORBIDDEN_ALG = /^(none|HS\d+)$/i;
const SCOPE_TOKEN = /^[\x21\x23-\x5b\x5d-\x7e]+$/;

export interface ResolvedConfig {
  issuer: string;
  local: boolean;
  typs: string[];
  algs: string[];
  skew: number;
  maxLifetime: number;
  requireResource: boolean;
  defaultScope: string[];
  now: () => number;
}

/** Media type comparison form of a `typ` value (RFC 7515 section 4.1.9): case-insensitive, `application/` implied. */
function normalizeTyp(typ: string): string {
  const lower = typ.toLowerCase();
  return lower.includes('/') ? lower : `application/${lower}`;
}

export function resolveConfig(config: WagVerifierConfig): ResolvedConfig {
  const local = config.insecureAllowLocalhostHttp === true;
  if (!isAllowedUrl(config.issuer, local)) throw new TypeError('issuer must be an https URL without query or fragment');
  if (typeof config.authorizeResource !== 'function') throw new TypeError('authorizeResource callback is required');
  const algs = config.allowedAlgs ?? ['ES256'];
  if (algs.length === 0 || algs.some((a) => FORBIDDEN_ALG.test(a))) {
    throw new TypeError('allowedAlgs must be non-empty asymmetric algorithms (no none, no HMAC)');
  }
  const typs = (config.acceptedTyps ?? [WAG_JWT_TYP, WAG_JWT_TYP_LEGACY]).map(normalizeTyp);
  if (typs.length === 0) throw new TypeError('acceptedTyps must not be empty');
  const skew = config.clockSkewSeconds ?? DEFAULTS.clockSkewSeconds;
  const maxLifetime = config.maxLifetimeSeconds ?? DEFAULTS.maxLifetimeSeconds;
  if (!(skew >= 0) || !(maxLifetime > 0)) throw new TypeError('clockSkewSeconds must be >= 0 and maxLifetimeSeconds > 0');
  const defaultScope = splitScope(config.defaultScope);
  if (defaultScope.length === 0) throw new TypeError('defaultScope must not be empty');
  if (config.acceptTokenEndpointAudience !== undefined && !isAllowedUrl(config.acceptTokenEndpointAudience, local)) {
    throw new TypeError('acceptTokenEndpointAudience must be a URL');
  }
  if (Array.isArray(config.registrations)) {
    const ids = new Set<string>();
    for (const r of config.registrations) {
      validateRegistration(r, config, local);
      if (ids.has(r.id)) throw new TypeError(`duplicate registration id ${r.id}`);
      ids.add(r.id);
    }
  }
  return {
    issuer: config.issuer,
    local,
    typs,
    algs,
    skew,
    maxLifetime,
    requireResource: config.requireResource ?? true,
    defaultScope,
    now: config.now ?? Date.now,
  };
}

function validateRegistration(r: WagRegistration, config: WagVerifierConfig, local: boolean): void {
  if (!r.id) throw new TypeError('registration id is required');
  if (!isAllowedUrl(r.issuer, local)) throw new TypeError(`registration ${r.id}: issuer must be an https URL without query or fragment`);
  if (r.allowedAlgs?.some((a) => FORBIDDEN_ALG.test(a))) throw new TypeError(`registration ${r.id}: forbidden algorithm`);
  if (r.requireAudTenant && !r.audTenants && !config.verifyAudTenant) {
    throw new TypeError(`registration ${r.id}: requireAudTenant needs audTenants or verifyAudTenant`);
  }
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null;
const str = (v: unknown): string | undefined => (typeof v === 'string' && v.length > 0 ? v : undefined);

export function splitScope(scope: string | string[] | undefined): string[] {
  if (Array.isArray(scope)) return [...new Set(scope)];
  return [...new Set((scope ?? '').split(' ').filter(Boolean))];
}

function decision(d: PolicyDecision): boolean {
  return typeof d === 'boolean' ? d : d.allow === true;
}

export function createVerifyFn(config: WagVerifierConfig, rc: ResolvedConfig) {
  const replay = config.replayStore ?? new MemoryReplayStore({ now: rc.now });
  const keys = new KeyResolver({
    fetch: config.fetch ?? globalThis.fetch.bind(globalThis),
    ttlMs: (config.keyCache?.ttlSeconds ?? DEFAULTS.keyCacheTtlSeconds) * 1000,
    minRefreshMs: (config.keyCache?.minRefreshIntervalSeconds ?? DEFAULTS.keyMinRefreshIntervalSeconds) * 1000,
    timeoutMs: config.keyCache?.fetchTimeoutMs ?? DEFAULTS.keyFetchTimeoutMs,
    allowLocalhostHttp: rc.local,
  });

  const lookup = async (iss: string): Promise<WagRegistration[]> => {
    if (typeof config.registrations !== 'function') return config.registrations; // validated at construction
    const list = await config.registrations(iss);
    for (const r of list) if (r.issuer === iss) validateRegistration(r, config, rc.local);
    return list;
  };

  async function run(assertion: string, ctx: VerifyContext, info: WagErrorContext): Promise<VerifiedWag> {
    const nowMs = ctx.now ?? rc.now();
    const now = nowMs / 1000;
    const fail = (code: WagErrorCode, detail?: string): never => {
      throw new WagError(code, detail, info);
    };

    // Decode without trusting anything: only typ, iss and the tenant claim are used before the signature check.
    if (typeof assertion !== 'string' || assertion.length === 0 || assertion.length > DEFAULTS.maxAssertionBytes) {
      return fail('WAG_ASSERTION_MALFORMED', 'missing or oversized assertion');
    }
    let header: ReturnType<typeof decodeProtectedHeader>;
    let unverified: JWTPayload;
    try {
      if (assertion.split('.').length !== 3) throw new Error('not a compact JWS');
      header = decodeProtectedHeader(assertion);
      unverified = decodeJwt(assertion);
    } catch {
      return fail('WAG_ASSERTION_MALFORMED', 'cannot decode assertion');
    }

    // 1. typ
    if (typeof header.typ !== 'string' || !rc.typs.includes(normalizeTyp(header.typ))) {
      return fail('WAG_TYP_INVALID', `typ ${String(header.typ)}`);
    }
    const iss = unverified.iss;
    if (typeof iss !== 'string' || !isAllowedUrl(iss, rc.local)) return fail('WAG_CLAIM_INVALID', 'iss');
    info.iss = iss;

    // 2. exactly one registration
    const candidates = (await lookup(iss)).filter((r) => r.issuer === iss);
    const matches = candidates.filter((r) => !r.tenant || unverified[r.tenant.claim] === r.tenant.value);
    if (matches.length === 0) {
      return fail(candidates.length ? 'WAG_TENANT_MISMATCH' : 'WAG_ISSUER_UNKNOWN', iss);
    }
    const [registration, extra] = matches as [WagRegistration, WagRegistration?];
    if (extra) return fail('WAG_ISSUER_AMBIGUOUS', `${registration.id}, ${extra.id}`);
    info.registrationId = registration.id;

    // 3 + 4. keys (only now), then signature
    const alg = header.alg;
    const algs = registration.allowedAlgs ?? rc.algs;
    if (typeof alg !== 'string' || FORBIDDEN_ALG.test(alg) || !algs.includes(alg)) {
      return fail('WAG_ALG_NOT_ALLOWED', `alg ${String(alg)}`);
    }
    if (typeof header.kid !== 'string' || header.kid.length === 0) return fail('WAG_KID_MISSING');
    const jwk = await keys.getKey(registration, header.kid, nowMs);
    if (jwk.alg !== undefined && jwk.alg !== alg) return fail('WAG_ALG_MISMATCH', `key alg ${jwk.alg}, header ${alg}`);
    if (jwk.use !== undefined && jwk.use !== 'sig') return fail('WAG_SIGNATURE_INVALID', 'key use is not sig');
    if (jwk.kty === 'oct') return fail('WAG_SIGNATURE_INVALID', 'symmetric key');
    let claims: JWTPayload;
    try {
      const key = await importJWK(jwk, alg);
      const verified = await compactVerify(assertion, key, { algorithms: [alg] });
      const parsed: unknown = JSON.parse(new TextDecoder().decode(verified.payload));
      if (!isRecord(parsed) || Array.isArray(parsed)) throw new Error('payload is not an object');
      claims = parsed as JWTPayload;
    } catch {
      return fail('WAG_SIGNATURE_INVALID');
    }

    // Required claims (now trusted)
    const sub = str(claims.sub);
    const jti = str(claims.jti);
    if (claims.iss !== iss) return fail('WAG_CLAIM_INVALID', 'iss changed');
    if (!sub || sub.length > 1024) return fail('WAG_CLAIM_INVALID', 'sub');
    if (!jti || jti.length > 512) return fail('WAG_CLAIM_INVALID', 'jti');
    const { exp, iat, nbf } = claims;
    if (typeof exp !== 'number' || !Number.isFinite(exp)) return fail('WAG_CLAIM_INVALID', 'exp');
    if (typeof iat !== 'number' || !Number.isFinite(iat)) return fail('WAG_CLAIM_INVALID', 'iat');
    if (nbf !== undefined && (typeof nbf !== 'number' || !Number.isFinite(nbf))) return fail('WAG_CLAIM_INVALID', 'nbf');
    info.sub = sub;
    info.jti = jti;

    // 5. audience: the AS issuer exactly, as a string or the only array item
    const aud = Array.isArray(claims.aud) && claims.aud.length === 1 ? claims.aud[0] : claims.aud;
    const audOk = typeof aud === 'string' && (aud === rc.issuer || aud === config.acceptTokenEndpointAudience);
    if (!audOk) return fail('WAG_AUD_INVALID');

    // 6. time
    if (exp - iat <= 0 || exp - iat > rc.maxLifetime) return fail('WAG_LIFETIME_EXCEEDED', `${exp - iat}s`);
    if (now - rc.skew >= exp) return fail('WAG_EXPIRED');
    if ((nbf ?? iat) - rc.skew > now) return fail('WAG_NOT_YET_VALID');
    if (iat - rc.skew > now) return fail('WAG_NOT_YET_VALID', 'iat in the future');

    const agent: WagAgent = {
      iss,
      sub,
      registrationId: registration.id,
      ...optional('workspace', str(claims['workspace'])),
      ...optional('agentId', str(claims['agent_id'])),
      ...optional('tenant', registration.tenant ? str(claims[registration.tenant.claim]) : str(claims['tenant'])),
      ...optional('platform', str(claims['platform'])),
      ...optional('audTenant', str(claims['aud_tenant'])),
    };

    // 7. resource
    let resource = ctx.resource;
    if (resource === undefined || resource === '') {
      if (rc.requireResource) return fail('WAG_RESOURCE_MISSING');
      resource = undefined;
    } else {
      info.resource = resource;
      if (!isAbsoluteUriWithoutFragment(resource)) return fail('WAG_RESOURCE_INVALID');
      if (!(await config.authorizeResource({ resource, agent, registration }))) return fail('WAG_RESOURCE_DENIED');
    }

    // 8. aud_tenant
    if (registration.requireAudTenant) {
      if (!agent.audTenant) return fail('WAG_AUD_TENANT_MISSING');
      if (registration.audTenants && !registration.audTenants.includes(agent.audTenant)) {
        return fail('WAG_AUD_TENANT_DENIED');
      }
      if (config.verifyAudTenant && !(await config.verifyAudTenant({ audTenant: agent.audTenant, agent, registration }))) {
        return fail('WAG_AUD_TENANT_DENIED');
      }
    }

    // 9. caller policy (never sees nickname)
    const policy = registration.policy;
    if (policy?.workspaces && !(agent.workspace && policy.workspaces.includes(agent.workspace))) return fail('WAG_AGENT_DENIED');
    if (policy?.agentIds && !(agent.agentId && policy.agentIds.includes(agent.agentId))) return fail('WAG_AGENT_DENIED');

    // 10. scope (computed before the hook so the hook sees what would be granted)
    const requested = splitScope(ctx.scope);
    if (!requested.every((s) => SCOPE_TOKEN.test(s))) return fail('WAG_SCOPE_INVALID');
    const explicit = requested.length > 0;
    const wanted = explicit ? requested : rc.defaultScope;
    const base: PolicyContextBase = { agent, registration, ...optional('resource', resource) };
    const allowedCfg = config.allowedScopes ?? rc.defaultScope;
    let allowed = typeof allowedCfg === 'function' ? await allowedCfg({ ...base, scope: wanted }) : allowedCfg;
    if (config.useScopeClaim && typeof claims.scope === 'string') {
      const ceiling = splitScope(claims.scope);
      allowed = allowed.filter((s) => ceiling.includes(s));
    }
    const scope = wanted.filter((s) => allowed.includes(s));
    if (scope.length === 0) return fail('WAG_SCOPE_DENIED');

    if (config.authorizeAgent && !decision(await config.authorizeAgent({ ...base, scope }))) return fail('WAG_AGENT_DENIED');

    // 11. replay (last, so a rejected request does not burn the jti)
    const ttl = Math.max(1, Math.ceil(exp - now + rc.skew + 1));
    if (!(await replay.add(`${registration.id}\u0000${jti}`, ttl))) return fail('WAG_REPLAY');

    const { nickname, ...safeClaims } = claims;
    return {
      agent,
      registration,
      scope,
      ...optional('resource', resource),
      jti,
      expiresAt: exp,
      claims: Object.freeze(safeClaims),
      display: typeof nickname === 'string' ? { nickname: nickname.slice(0, 64) } : {},
    };
  }

  return async function verifyWag(assertion: string, ctx: VerifyContext = {}): Promise<VerifiedWag> {
    const info: WagErrorContext = {};
    try {
      return await run(assertion, ctx, info);
    } catch (err) {
      // Whatever threw (a check or a user callback), logs get the facts known so far.
      if (err instanceof WagError && Object.keys(err.context).length === 0) {
        throw new WagError(err.code, err.detail, { ...info });
      }
      throw err;
    }
  };
}

type PolicyContextBase = { agent: WagAgent; registration: WagRegistration; resource?: string };

function optional<K extends string, V>(key: K, value: V | undefined): { [P in K]?: V } {
  return value === undefined ? {} : ({ [key]: value } as { [P in K]?: V });
}

function isAbsoluteUriWithoutFragment(value: string): boolean {
  try {
    const u = new URL(value);
    return !u.hash && !value.includes('#') && /^[a-z][a-z0-9+.-]*:$/i.test(u.protocol);
  } catch {
    return false;
  }
}
