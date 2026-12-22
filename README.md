# tailwag

**Accept Workload Authorization Grants (WAG) in your OAuth 2.0 authorization server.** A TypeScript library that verifies
RFC 7523 JWT bearer assertions from AI agent platforms and workload identity providers, then issues audience-restricted
access tokens for your MCP servers. Includes a local test issuer and a conformance checker for any authorization server.

[![npm version](https://img.shields.io/npm/v/tailwag)](https://www.npmjs.com/package/tailwag)
[![npm downloads](https://img.shields.io/npm/dm/tailwag)](https://www.npmjs.com/package/tailwag)
[![types](https://img.shields.io/npm/types/tailwag)](https://www.npmjs.com/package/tailwag)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![ci](https://github.com/frankTurtle/tailwag/actions/workflows/ci.yml/badge.svg)](https://github.com/frankTurtle/tailwag/actions/workflows/ci.yml)
[![Azure Pipelines](https://dev.azure.com/frankturtle/tailwag/_apis/build/status%2FfrankTurtle.tailwag?branchName=develop)](https://dev.azure.com/frankturtle/tailwag/_build/latest?definitionId=12&branchName=develop)
[![CodeQL](https://github.com/frankTurtle/tailwag/actions/workflows/github-code-scanning/codeql/badge.svg)](https://github.com/frankTurtle/tailwag/actions/workflows/github-code-scanning/codeql)
[![rollcage](https://github.com/frankTurtle/tailwag/actions/workflows/rollcage.yml/badge.svg)](https://github.com/frankTurtle/tailwag/actions/workflows/rollcage.yml)
[![coverage: at least 95% of core lines](https://img.shields.io/badge/core%20coverage-%E2%89%A595%25-brightgreen)](vitest.config.ts)
![node >= 20](https://img.shields.io/badge/node-%3E%3D20-brightgreen)
![runtime: Node, Bun, Deno, Workers](https://img.shields.io/badge/runtime-Node%20%7C%20Bun%20%7C%20Deno%20%7C%20Workers-informational)
![ESM and CJS](https://img.shields.io/badge/module-ESM%20%2B%20CJS-informational)
[![one runtime dependency: jose](https://img.shields.io/badge/dependencies-1%20(jose)-blue)](package.json)
[![Conventional Commits](https://img.shields.io/badge/Conventional%20Commits-1.0.0-fe5196.svg)](https://www.conventionalcommits.org)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

**Contents:** [Quickstart](#30-second-quickstart) · [Try it locally](#try-it-locally) · [What each check prevents](#what-each-check-prevents) ·
[Conformance action](#conformance-check-in-ci) · [FAQ](#faq) · [Contributing](CONTRIBUTING.md)

> **Status: individual draft, beta, will change.** WAG is not an IETF standard. This package implements
> [`draft-carleton-workload-authz-grant-02`](https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant)
> (individual submission, Nov 2026), with the deployed format taken from Anthropic's
> [Accept workload authorization grants](https://platform.claude.com/docs/en/managed-agents/accept-workload-authorization-grants)
> guide and the MCP
> [workload identity federation extension](https://github.com/modelcontextprotocol/ext-auth/blob/main/specification/experimental/workload-identity-federation.mdx).
> Expect breaking changes before 1.0. The draft's security section is itself incomplete.

WAG is a profile of the RFC 7523 JWT bearer grant. An agent platform (the Workload Identity Provider) signs a
short-lived JWT naming one agent. The agent posts it to your token endpoint and gets an access token for an MCP
server. There is no client authentication and no per-agent client registration: an admin registers each issuer once.

## 30-second quickstart

```bash
npm install tailwag
```

```ts
import { createWagVerifier, wagMetadata } from 'tailwag';
import { wagTokenEndpoint } from 'tailwag/hono'; // or 'tailwag/express'

const verifier = createWagVerifier({
  issuer: 'https://auth.example.com', // your AS issuer: grants must name it in `aud`
  // Registered once per customer. Keys come from <issuer>/.well-known/openid-configuration by default.
  registrations: [{ id: 'acme', issuer: 'https://identity.anthropic.com/issuers/iss_abc' }],
  authorizeResource: ({ resource, registration }) => allowedMcpServers(registration).includes(resource),
  defaultScope: 'tickets:read',
  allowedScopes: ['tickets:read', 'tickets:write'],
  issueAccessToken: async ({ agent, scope, resource }) => ({
    access_token: await mintJwt({ sub: agent.sub, scope, aud: resource }), // audience = resource
    expires_in: 300,
  }),
});

app.post('/token', wagTokenEndpoint(verifier));
// Advertise support in your RFC 8414 metadata:
app.get('/.well-known/oauth-authorization-server', (c) => c.json(wagMetadata({ issuer, token_endpoint })));
```

Workers, Bun and Deno need no adapter: `verifier.handleTokenRequest(request)` takes a Web `Request` and returns a Web `Response`.
`verifier.verifyWag(assertion, { resource, scope })` runs only the checks and returns the verified agent.

A complete AS + MCP server lives in [`examples/hono-mcp`](examples/hono-mcp).

## Try it locally

```bash
npm run build
npx tailwag issuer --port 4455                 # test issuer: ES256 key, openid-configuration + JWKS
npm run example                                  # AS + MCP server trusting the test issuer
npx tailwag mint --aud http://localhost:8787 --scope tickets:read   # prints a grant
npx tailwag mint --aud http://localhost:8787 --expired              # a deliberately broken one
npx tailwag check http://localhost:8787/token --resource http://localhost:8787/mcp \
  --scope tickets:read --forbidden-scope admin       # conformance report for an AS
```

`mint` flags for broken grants: `--expired --bad-typ --hs256 --alg-none --nbf-future --long-lived --jwk-inject
--jku-inject --unknown-kid --bad-signature`, plus `--jti <id>` (or `--replay`, a fixed jti) to submit the same
grant twice. `check` works against any AS that has been told to trust the test issuer. For tests, use
`createTestIssuer()` from `tailwag/testing`; it serves its own documents in-process through `issuer.fetch`.

The local issuer is `http://localhost`, which the verifier refuses unless you set `insecureAllowLocalhostHttp: true`
(development only). Its private key is written to `.tailwag/` (git-ignored).

## What each check prevents

Checks run in this order. Every one is required.

| # | Check | What it prevents |
|---|-------|------------------|
| 1 | `typ` is `oauth-wag+jwt` (set is configurable) | Another JWT, such as an ID token or access token, being replayed as a grant |
| 2 | `iss` matches exactly one registration (and its tenant claim) | Unknown issuers, look-alike issuer strings, and one customer's grant resolving into another's registration |
| 3 | Keys are fetched only after step 2, only from the registration; `jku`/`x5u`/`jwk`/`x5c` are ignored; refresh on TTL and once per rate limit on unknown `kid` | Attacker-supplied keys, SSRF through headers, and fetch storms |
| 4 | Signature, with `alg` in the allowlist and equal to the key's `alg`; `none` and HMAC refused | Unsigned grants and public-key-as-HMAC-secret confusion |
| 5 | `aud` is the AS issuer, as a string or the only array item | Grants meant for another AS being accepted here, and multi-audience grants |
| 6 | `nbf <= now < exp`, skew, `exp - iat` <= max lifetime | Stolen grants staying useful, early use, and platforms minting long-lived grants |
| 7 | `resource` is one this customer may use | Using a customer's trust to get tokens for someone else's MCP server |
| 8 | `aud_tenant` required and checked against the customer, when the registration demands it | One issuer reaching accounts that belong to a different customer |
| 9 | Caller policy on `iss` + `sub` (plus workspace and `agent_id`); `nickname` never used | Issuer-wide access for every agent in an organization, and spoofing by naming an agent |
| 10 | Granted scope ⊆ requested ∩ allowed (default scope if none requested) | Scope escalation |
| 11 | `jti` accepted once per registration (pluggable TTL store) | Replay of an intercepted grant within its lifetime |

Responses are standard OAuth JSON. `error_description` names who must act ("AS admin" for trust and permission
problems, "platform" for bad assertions). The typed internal code (`WAG_REPLAY`, `WAG_ISSUER_UNKNOWN`, ...) is passed
only to your `onReject` callback for logging. Every trust failure produces the same response text, so a caller cannot tell
which registrations exist. Access tokens are never accompanied by a `refresh_token`.

## Conformance check in CI

If you run an authorization server that should accept WAGs, the `tailwag check` suite sends it a valid grant and a set of
broken ones, and reports whether each is handled correctly. It does **not** test every rule in the table above:

| Table rule | Covered by `tailwag check`? |
|------------|-----------------------------|
| 1, 2, 3, 4, 5, 6, 11 (`typ`, issuer, key source, signature and `alg`, `aud`, time claims, replay) | Always. This includes `alg: none`, HS256 key confusion, `jwk`/`jku` header injection, an unknown `kid`, a two-item `aud` array and a replayed `jti`. |
| 7 (`resource`) | Only when you pass `--forbidden-resource <url>` (action input `forbidden-resource`), a resource the test customer must not get tokens for. |
| 10 (scope) | Only when you pass `--forbidden-scope <scope>` (action input `forbidden-scope`). |
| 8 (`aud_tenant`) and 9 (caller policy on `iss` + `sub`, workspace, `agent_id`) | Not covered. They depend on your registrations and policy, so test them with your own tests against `createWagVerifier`. |

Also checked: a valid grant is accepted with `expires_in`, `Cache-Control: no-store` and no `refresh_token`. Key refresh timing (the rate limit
and TTL in rule 3) is not tested over HTTP either.

In GitHub Actions,
start your server in the job and add:

```yaml
- uses: frankTurtle/tailwag@v0.1.4   # pin a commit SHA in production
  with:
    token-endpoint: http://localhost:8787/token
    resource: http://localhost:8787/mcp
    scope: tickets:read
    forbidden-scope: admin
    forbidden-resource: http://localhost:8787/other-mcp   # optional: covers rule 7
```

The action starts the local test issuer on the runner; your server must trust it (development only, see `insecureAllowLocalhostHttp`).
It builds the checker from the ref you pin, so it does not depend on npm.

## Replay store for several instances

`MemoryReplayStore` is the default and is correct for one process. For several instances share a store.
The contract is atomic: resolve `true` if the key was new.

```ts
import { createClient } from 'redis';
const redis = await createClient({ url: process.env.REDIS_URL }).connect();

const replayStore = {
  add: async (key: string, ttlSeconds: number) =>
    (await redis.set(`wag:jti:${key}`, '1', { NX: true, EX: ttlSeconds })) === 'OK',
};
createWagVerifier({ /* ... */ replayStore });
```

## Configuration notes

- `acceptedTyps` (default `['oauth-wag+jwt', 'tailwag+jwt']`): widened only on purpose. Values are compared as media
  types ([RFC 7515 section 4.1.9](https://www.rfc-editor.org/rfc/rfc7515#section-4.1.9)), so case and an
  `application/` prefix do not matter. `tailwag+jwt` is what tailwag 0.1.0 to 0.1.3 sent by mistake; it is deprecated
  and leaves the defaults in 0.2.0. Set `['oauth-wag+jwt']` to refuse it now. Claude Tag tokens use a different format
  and are not grants (see
  [Anthropic's guide](https://platform.claude.com/docs/en/managed-agents/accept-workload-authorization-grants)).
- `allowedAlgs` (default `['ES256']`), `clockSkewSeconds` (5), `maxLifetimeSeconds` (60), `requireResource` (true).
- `acceptTokenEndpointAudience`: opt in to also accepting the token endpoint URL as `aud`.
- `useScopeClaim`: treat the grant's `scope` claim as an extra ceiling (default off).
- Registrations can be a static array or a lookup `(iss) => registrations[]`.

## FAQ

**What is a Workload Authorization Grant?** A profile of the RFC 7523 JWT bearer grant. An agent platform signs a short-lived JWT
naming one agent, and the agent exchanges it at your token endpoint for an access token. No client secret and no per-agent client
registration; an admin registers each issuer once.

**How do I accept Claude Managed Agents grants on my MCP server's authorization server?** Register the customer's issuer URL
(`https://identity.anthropic.com/issuers/iss_...`) as a registration, restrict resources and scopes, and mount the token endpoint.
The quickstart above does exactly that, and the test suite includes a fixture built from the sample claims in Anthropic's guide.

**How is this different from client credentials or token exchange (RFC 8693)?** Client credentials needs a pre-provisioned secret per
client. WAG needs none: trust is anchored in the issuer registration and the signature, and the grant lives at most about 45 seconds.

**Does it issue the access token for me?** No. You supply `issueAccessToken`, so you keep control of the token format, signing keys and
lifetime. The library guarantees the audience you are told to use is the `resource` that passed the checks, and it never returns a refresh token.

**Does it run on Cloudflare Workers, Bun or Deno?** Yes. The core uses Web `Request`/`Response`, Web Crypto and `fetch`. Node is only needed for the CLI and the Express adapter.

## Compatibility

Node >= 20, ESM and CJS, runtime-agnostic (Web Crypto, `fetch`). The only runtime dependency is [`jose`](https://github.com/panva/jose).

## Development

```bash
npm ci && npm run lint && npm run typecheck && npm test && npm run build && npm run e2e
```

Workflow: gitflow (`feature/*` into `develop`, `release/*` into `main`), conventional commits, changesets for releases.
Repository guardrails come from [Rollcage](https://github.com/frankTurtle/rollcage) (`.rollcage.json`, `.claude/`, `policy/`).

## License

[MIT](LICENSE) © 2026 Barret Nobel. Source files carry SPDX identifiers. The one runtime dependency, `jose`, is MIT licensed; development-only tooling (for example `lightningcss`, MPL-2.0, pulled in by the test runner) is not distributed with the package.
