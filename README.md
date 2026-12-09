# oauth-wag

Authorization-server side of the **Workload Authorization Grant (WAG)**, plus a local test issuer and a conformance checker.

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
npm install oauth-wag
```

```ts
import { createWagVerifier, wagMetadata } from 'oauth-wag';
import { wagTokenEndpoint } from 'oauth-wag/hono'; // or 'oauth-wag/express'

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
npx oauth-wag issuer --port 4455                 # test issuer: ES256 key, openid-configuration + JWKS
npm run example                                  # AS + MCP server trusting the test issuer
npx oauth-wag mint --aud http://localhost:8787 --scope tickets:read   # prints a grant
npx oauth-wag mint --aud http://localhost:8787 --expired              # a deliberately broken one
npx oauth-wag check http://localhost:8787/token --resource http://localhost:8787/mcp \
  --scope tickets:read --forbidden-scope admin       # conformance report for an AS
```

`mint` flags for broken grants: `--expired --bad-typ --hs256 --alg-none --nbf-future --long-lived --jwk-inject
--jku-inject --unknown-kid --bad-signature`, plus `--jti <id>` (or `--replay`, a fixed jti) to submit the same
grant twice. `check` works against any AS that has been told to trust the test issuer. For tests, use
`createTestIssuer()` from `oauth-wag/testing`; it serves its own documents in-process through `issuer.fetch`.

The local issuer is `http://localhost`, which the verifier refuses unless you set `insecureAllowLocalhostHttp: true`
(development only). Its private key is written to `.oauth-wag/` (git-ignored).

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

- `acceptedTyps` (default `['oauth-wag+jwt']`): widened only on purpose. The type Claude Tag uses is an open question in
  [issue #32](https://github.com/pcarleton/draft-carleton-workload-authz-grant/issues/32).
- `allowedAlgs` (default `['ES256']`), `clockSkewSeconds` (5), `maxLifetimeSeconds` (60), `requireResource` (true).
- `acceptTokenEndpointAudience`: opt in to also accepting the token endpoint URL as `aud`.
- `useScopeClaim`: treat the grant's `scope` claim as an extra ceiling (default off).
- Registrations can be a static array or a lookup `(iss) => registrations[]`.

## Compatibility

Node >= 20, ESM and CJS, runtime-agnostic (Web Crypto, `fetch`). The only runtime dependency is [`jose`](https://github.com/panva/jose).

## Development

```bash
npm ci && npm run lint && npm run typecheck && npm test && npm run build && npm run e2e
```

Workflow: gitflow (`feature/*` into `develop`, `release/*` into `main`), conventional commits, changesets for releases.
Repository guardrails come from [Rollcage](https://github.com/frankTurtle/rollcage) (`.rollcage.json`, `.claude/`, `policy/`).

## License

MIT
