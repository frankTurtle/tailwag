// SPDX-FileCopyrightText: 2026 Barret Nobel
// SPDX-License-Identifier: MIT

import { serve } from '@hono/node-server';
import { createApp } from './app.js';

const port = Number(process.env['PORT'] ?? 8787);
const origin = process.env['ORIGIN'] ?? `http://localhost:${port}`;
const trusted = process.env['WAG_ISSUER'] ?? 'http://localhost:4455'; // the `oauth-wag issuer` default

const app = await createApp({
  origin,
  trustedIssuers: [{ id: 'local-test-issuer', issuer: trusted }],
  allowLocalhostHttp: true, // development only: the test issuer is http://localhost
});

serve({ fetch: app.fetch, port });
console.log(`AS + MCP server on ${origin}\n  token endpoint ${origin}/token\n  MCP endpoint   ${origin}/mcp\n  trusting       ${trusted}`);
