// SPDX-FileCopyrightText: 2026 Barret Nobel
// SPDX-License-Identifier: MIT

// Real-process end to end: test issuer + example AS/MCP server + mint + check, using the built CLI.
import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { WAG_GRANT_TYPE } from '../dist/index.js';
import { BREAKAGES } from '../dist/testing.js';
import { join } from 'node:path';

const cli = new URL('../dist/cli.js', import.meta.url).pathname;
const dir = mkdtempSync(join(tmpdir(), 'oauth-wag-e2e-'));
const keyFile = join(dir, 'issuer.jwk.json');
const ISSUER_PORT = 4455;
const AS_PORT = 8787;
const AS = `http://localhost:${AS_PORT}`;
const children = [];

const run = (args) => spawnSync(process.execPath, [cli, ...args, '--key-file', keyFile], { encoding: 'utf8' });
const start = (cmd, args, env = {}) => {
  const p = spawn(cmd, args, { env: { ...process.env, ...env }, stdio: 'ignore' });
  children.push(p);
  return p;
};
const waitFor = async (url) => {
  for (let i = 0; i < 100; i++) {
    try { if ((await fetch(url)).status < 500) return; } catch { /* retry */ }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`timeout waiting for ${url}`);
};
const post = async (assertion, resource = `${AS}/mcp`) =>
  fetch(`${AS}/token`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ grant_type: WAG_GRANT_TYPE, assertion, resource }) });

let failed = false;
const expect = (name, ok, extra = '') => { console.log(`${ok ? 'ok  ' : 'FAIL'} ${name} ${extra}`); if (!ok) failed = true; };

try {
  start(process.execPath, [cli, 'issuer', '--port', String(ISSUER_PORT), '--key-file', keyFile]);
  await waitFor(`http://localhost:${ISSUER_PORT}/.well-known/openid-configuration`);
  start(process.execPath, ['--import', 'tsx', 'examples/hono-mcp/src/server.ts'], { PORT: String(AS_PORT) });
  await waitFor(`${AS}/.well-known/oauth-authorization-server`);

  const good = run(['mint', '--aud', AS, '--scope', 'tickets:read']).stdout.trim();
  const res = await post(good);
  const body = await res.json();
  expect('valid grant accepted', res.status === 200 && body.token_type === 'Bearer' && !('refresh_token' in body));
  const mcp = await fetch(`${AS}/mcp`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${body.access_token}` }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'whoami' } }) });
  expect('MCP accepts the issued token', mcp.status === 200);

  for (const flag of Object.keys(BREAKAGES).map((f) => `--${f}`)) {
    const r = await post(run(['mint', '--aud', AS, flag]).stdout.trim());
    expect(`rejects ${flag}`, r.status === 400 && (await r.json()).error === 'invalid_grant');
  }
  const replay = run(['mint', '--aud', AS, '--replay']).stdout.trim();
  expect('replay: first use accepted', (await post(replay)).status === 200);
  expect('replay: second use rejected', (await post(replay)).status === 400);

  const check = run(['check', `${AS}/token`, '--resource', `${AS}/mcp`, '--scope', 'tickets:read', '--forbidden-scope', 'admin', '--forbidden-resource', 'https://elsewhere.example/mcp']);
  console.log(check.stdout);
  expect('oauth-wag check reports all pass', check.status === 0);
} finally {
  for (const c of children) c.kill();
  rmSync(dir, { recursive: true, force: true });
}
process.exit(failed ? 1 : 0);
