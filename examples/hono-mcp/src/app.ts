import { Hono } from 'hono';
import { SignJWT, exportJWK, generateKeyPair, jwtVerify } from 'jose';
import { createWagVerifier, wagMetadata } from 'oauth-wag';
import type { WagVerifierConfig } from 'oauth-wag';
import { wagTokenEndpoint } from 'oauth-wag/hono';

export interface AppOptions {
  /** This server's public origin. It is both the AS issuer and the MCP server host. */
  origin: string;
  /** Registered Workload Identity Provider issuers (what an admin sets up once per customer). */
  trustedIssuers: Array<{ id: string; issuer: string }>;
  /** Development only: allow http://localhost issuers such as the test issuer. */
  allowLocalhostHttp?: boolean;
  fetch?: typeof fetch;
  now?: () => number;
}

const SCOPES = ['tickets:read', 'tickets:write'];

export async function createApp(opts: AppOptions): Promise<Hono> {
  const issuer = opts.origin.replace(/\/$/, '');
  const resource = `${issuer}/mcp`;
  // Key that signs the access tokens this AS mints. The MCP server below verifies with its public half.
  const { privateKey, publicKey } = await generateKeyPair('ES256');
  const publicJwk = { ...(await exportJWK(publicKey)), alg: 'ES256', kid: 'example-at-1' };

  const config: WagVerifierConfig = {
    issuer,
    registrations: opts.trustedIssuers.map((t) => ({ id: t.id, issuer: t.issuer })),
    // Step 7: which MCP servers may these customers use? Here, only this one.
    authorizeResource: ({ resource: r }) => r === resource,
    defaultScope: 'tickets:read',
    allowedScopes: SCOPES,
    // Step 9: caller policy. Identify agents by iss + sub, never by nickname.
    authorizeAgent: ({ agent }) => agent.sub.length > 0,
    insecureAllowLocalhostHttp: opts.allowLocalhostHttp ?? false,
    ...(opts.fetch ? { fetch: opts.fetch } : {}),
    ...(opts.now ? { now: opts.now } : {}),
    onReject: (err) => console.warn(`[wag] rejected ${err.code} ${JSON.stringify(err.context)}`),
    issueAccessToken: async ({ agent, scope, resource: aud }) => ({
      access_token: await new SignJWT({ scope: scope.join(' ') })
        .setProtectedHeader({ alg: 'ES256', kid: 'example-at-1' })
        .setIssuer(issuer)
        .setSubject(agent.sub)
        .setAudience(aud ?? resource) // audience restricted to the requested resource
        .setIssuedAt()
        .setExpirationTime('5m')
        .sign(privateKey),
      expires_in: 300,
    }),
  };
  const verifier = createWagVerifier(config);

  const app = new Hono();

  app.get('/.well-known/oauth-authorization-server', (c) =>
    c.json(wagMetadata({ issuer, token_endpoint: `${issuer}/token`, response_types_supported: ['code'] })),
  );
  app.get('/.well-known/oauth-protected-resource', (c) =>
    c.json({ resource, authorization_servers: [issuer], scopes_supported: SCOPES }),
  );
  app.post('/token', wagTokenEndpoint(verifier));

  // --- MCP server (streamable HTTP, JSON responses only) -------------------------------------
  const unauthorized = (c: { header: (k: string, v: string) => void; json: (b: unknown, s: 401) => Response }): Response => {
    c.header('WWW-Authenticate', `Bearer resource_metadata="${issuer}/.well-known/oauth-protected-resource"`);
    return c.json({ error: 'unauthorized' }, 401);
  };

  app.get('/mcp', (c) => c.body(null, 405, { Allow: 'POST' })); // no server-initiated SSE stream

  app.post('/mcp', async (c) => {
    const bearer = /^Bearer (.+)$/i.exec(c.req.header('authorization') ?? '')?.[1];
    if (!bearer) return unauthorized(c);
    let claims;
    try {
      ({ payload: claims } = await jwtVerify(bearer, async () => (await import('jose')).importJWK(publicJwk, 'ES256'), {
        issuer,
        audience: resource, // a token minted for another resource is refused here
        algorithms: ['ES256'],
        ...(opts.now ? { currentDate: new Date(opts.now()) } : {}),
      }));
    } catch {
      return unauthorized(c);
    }
    const msg = (await c.req.json().catch(() => null)) as { id?: number | string; method?: string; params?: Record<string, unknown> } | null;
    if (!msg || typeof msg.method !== 'string') return c.json({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } }, 400);
    if (msg.id === undefined) return c.body(null, 202); // notification
    const reply = (result: unknown): Response => c.json({ jsonrpc: '2.0', id: msg.id, result });
    switch (msg.method) {
      case 'initialize':
        return reply({
          protocolVersion: '2025-06-18',
          capabilities: { tools: {} },
          serverInfo: { name: 'oauth-wag-example', version: '0.0.0' },
        });
      case 'ping':
        return reply({});
      case 'tools/list':
        return reply({ tools: [{ name: 'whoami', description: 'Return the agent identity and scope on this token.', inputSchema: { type: 'object', properties: {} } }] });
      case 'tools/call':
        return reply({ content: [{ type: 'text', text: JSON.stringify({ sub: claims.sub, scope: claims['scope'] }) }] });
      default:
        return c.json({ jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'Method not found' } });
    }
  });

  return app;
}
