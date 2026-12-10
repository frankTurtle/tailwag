# tailwag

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
