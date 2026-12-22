# tailwag

## 0.1.4

Fixes the grant `typ`. Versions 0.1.0 to 0.1.3 expected `tailwag+jwt`, but the draft and Claude Managed Agents use `oauth-wag+jwt`, so real grants were refused with `invalid_grant` under the default config.

- `WAG_JWT_TYP` is now `oauth-wag+jwt`. The verifier accepts it by default, and the test issuer, `tailwag mint` and `tailwag check` send it.
- `typ` is compared as a media type (RFC 7515 section 4.1.9): case-insensitive, with an optional `application/` prefix.
- `tailwag+jwt` is still accepted by default, so grants minted by 0.1.0 to 0.1.3 keep working. It is deprecated (`WAG_JWT_TYP_LEGACY`) and leaves the defaults in 0.2.0. Set `acceptedTyps: ['oauth-wag+jwt']` to refuse it now.
- If you set `acceptedTyps: ['oauth-wag+jwt']` as a workaround, you can remove it.

## 0.1.3

Shortens the GitHub Action description to meet the Marketplace limit of 125 characters, and pins the README action example to this version. No library changes.

## 0.1.2

Documentation only: README conformance coverage table and Azure Pipelines badge. CI now also runs on Azure Pipelines (`azure-pipelines.yml`). No code changes.

## 0.1.1

Documentation only: README badges. No code changes.

## 0.1.0

Initial release. Implements `draft-carleton-workload-authz-grant-02` (individual draft; will change).

- `createWagVerifier`, `verifier.verifyWag`, `verifier.handleTokenRequest` (Web `Request` in, `Response` out).
- All eleven verification checks, typed internal error codes, OAuth error responses naming who must act.
- Key discovery and caching, memory replay store, `wagMetadata`.
- Adapters: `tailwag/hono`, `tailwag/express`.
- `tailwag/testing` (`createTestIssuer`, `runChecks`) and the `tailwag` CLI (`issuer`, `mint`, `check`).
- `examples/hono-mcp`.
- GitHub Action (`action.yml`) that runs the conformance check against a token endpoint.
- Open-source readiness: MIT licence with SPDX headers, contributing guide, issue templates, discovery-friendly README and package metadata.
