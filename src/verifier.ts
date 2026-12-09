import { DEFAULTS, WAG_GRANT_TYPE } from './constants.js';
import { WagError } from './errors.js';
import type { TokenResponseBody, VerifyContext, WagVerifier, WagVerifierConfig, VerifiedWag } from './types.js';
import { createVerifyFn, resolveConfig, splitScope } from './verify.js';

const JSON_HEADERS = {
  'content-type': 'application/json',
  'cache-control': 'no-store',
  pragma: 'no-cache',
};

export function createWagVerifier(config: WagVerifierConfig): WagVerifier {
  const rc = resolveConfig(config);
  const verify = createVerifyFn(config, rc);

  const errorResponse = (err: WagError): Response =>
    new Response(JSON.stringify(err.toOAuthBody(config.errorUri)), {
      status: err.status,
      headers: err.status === 405 ? { ...JSON_HEADERS, allow: 'POST' } : JSON_HEADERS,
    });

  async function issue(v: VerifiedWag): Promise<TokenResponseBody> {
    if (!config.issueAccessToken) throw new WagError('WAG_TOKEN_ISSUANCE_FAILED', 'issueAccessToken is not configured');
    const issued = await config.issueAccessToken({
      agent: v.agent,
      registration: v.registration,
      scope: v.scope,
      ...(v.resource === undefined ? {} : { resource: v.resource }),
      claims: v.claims,
    });
    if (typeof issued.access_token !== 'string' || issued.access_token.length === 0) {
      throw new WagError('WAG_TOKEN_ISSUANCE_FAILED', 'empty access_token');
    }
    if (!Number.isInteger(issued.expires_in) || issued.expires_in <= 0) {
      throw new WagError('WAG_TOKEN_ISSUANCE_FAILED', 'expires_in must be a positive integer');
    }
    const scope = issued.scope === undefined ? v.scope : splitScope(issued.scope);
    if (!scope.every((s) => v.scope.includes(s))) {
      throw new WagError('WAG_TOKEN_ISSUANCE_FAILED', 'issued scope exceeds granted scope');
    }
    // Only these four fields are ever returned. In particular, never a refresh_token.
    return { access_token: issued.access_token, token_type: 'Bearer', expires_in: issued.expires_in, scope: scope.join(' ') };
  }

  async function parseForm(request: Request): Promise<URLSearchParams> {
    if (request.method !== 'POST') throw new WagError('WAG_METHOD_NOT_ALLOWED');
    const type = (request.headers.get('content-type') ?? '').split(';')[0]?.trim().toLowerCase();
    if (type !== 'application/x-www-form-urlencoded') throw new WagError('WAG_REQUEST_INVALID', 'content-type');
    const body = await request.text();
    if (body.length > DEFAULTS.maxRequestBytes) throw new WagError('WAG_REQUEST_INVALID', 'body too large');
    return new URLSearchParams(body);
  }

  function single(form: URLSearchParams, name: string): string | undefined {
    const all = form.getAll(name);
    if (all.length > 1) throw new WagError(name === 'resource' ? 'WAG_RESOURCE_INVALID' : 'WAG_REQUEST_INVALID', `duplicate ${name}`);
    return all[0];
  }

  async function handleTokenRequest(request: Request): Promise<Response> {
    try {
      const form = await parseForm(request);
      if (single(form, 'grant_type') !== WAG_GRANT_TYPE) throw new WagError('WAG_UNSUPPORTED_GRANT_TYPE');
      const assertion = single(form, 'assertion');
      if (!assertion) throw new WagError('WAG_REQUEST_INVALID', 'assertion missing');
      const ctx: VerifyContext = {};
      const resource = single(form, 'resource');
      const scope = single(form, 'scope');
      if (resource !== undefined) ctx.resource = resource;
      if (scope !== undefined) ctx.scope = scope;
      const verified = await verify(assertion, ctx);
      return new Response(JSON.stringify(await issue(verified)), { status: 200, headers: JSON_HEADERS });
    } catch (err) {
      if (err instanceof WagError) {
        config.onReject?.(err, request);
        return errorResponse(err);
      }
      config.onError?.(err, request);
      return errorResponse(new WagError('WAG_TOKEN_ISSUANCE_FAILED', 'unexpected error'));
    }
  }

  return { config, verifyWag: verify, handleTokenRequest };
}

/** Functional form of `verifier.verifyWag`. */
export const verifyWag = (v: WagVerifier, assertion: string, ctx?: VerifyContext): Promise<VerifiedWag> =>
  v.verifyWag(assertion, ctx);

/** Functional form of `verifier.handleTokenRequest`. */
export const handleTokenRequest = (v: WagVerifier, request: Request): Promise<Response> =>
  v.handleTokenRequest(request);
