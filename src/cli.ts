import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import type { JWK } from 'jose';
import { runChecks } from './testing/check.js';
import { createTestIssuer } from './testing/issuer.js';
import type { MintOptions, TestIssuer } from './testing/issuer.js';

const USAGE = `oauth-wag: local WAG test issuer and conformance tools

  oauth-wag issuer [--port 4455] [--key-file .oauth-wag/issuer.jwk.json]
      Serve /.well-known/openid-configuration and /jwks.json for a generated ES256 key.
  oauth-wag mint --aud <as-issuer> [--sub <agent>] [--scope "a b"] [--resource-free flags]
      Print a grant. Broken variants: --expired --bad-typ --hs256 --alg-none --nbf-future
      --long-lived --jwk-inject --jku-inject --unknown-kid --bad-signature
      Fixed jti for replay tests: --jti <id> (or --replay, which uses a fixed jti you can submit twice).
  oauth-wag check <token-endpoint> --resource <url> [--aud <as-issuer>] [--scope s]
      [--forbidden-scope s] [--forbidden-resource url] [--json]
      Run the conformance suite against an AS that trusts the test issuer.

Common: --issuer <url> (default http://localhost:4455), --key-file <path>
`;

const COMMON = {
  issuer: { type: 'string', default: 'http://localhost:4455' },
  'key-file': { type: 'string', default: '.oauth-wag/issuer.jwk.json' },
  help: { type: 'boolean', short: 'h' },
} as const;

async function loadIssuer(issuerUrl: string, keyFile: string, create: boolean): Promise<TestIssuer> {
  const path = resolve(keyFile);
  let privateJwk: JWK | undefined;
  try {
    privateJwk = JSON.parse(await readFile(path, 'utf8')) as JWK;
  } catch {
    if (!create) throw new Error(`No key at ${path}. Start the issuer first: oauth-wag issuer`);
  }
  const issuer = await createTestIssuer({ issuer: issuerUrl, ...(privateJwk ? { privateJwk, kid: privateJwk.kid } : {}) });
  if (!privateJwk) {
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, JSON.stringify(issuer.exportPrivateJwk(), null, 2), { mode: 0o600 });
  }
  return issuer;
}

async function main(argv: string[]): Promise<number> {
  const [cmd, ...rest] = argv;
  if (!cmd || cmd === '--help' || cmd === '-h' || cmd === 'help') {
    process.stdout.write(USAGE);
    return cmd ? 0 : 1;
  }

  if (cmd === 'issuer') {
    const { values } = parseArgs({ args: rest, options: { ...COMMON, port: { type: 'string', default: '4455' } } });
    const port = Number(values.port);
    const issuer = await loadIssuer(values.issuer, values['key-file'], true);
    const server = await issuer.listen(port);
    process.stdout.write(
      [
        `Test issuer: ${issuer.issuer}  (listening on ${server.url})`,
        `Key file:    ${resolve(values['key-file'])}  (private key, git-ignored; keep it out of commits)`,
        `kid:         ${issuer.kid}`,
        '',
        'Register it in your AS (development only):',
        `  { id: 'local-test', issuer: '${issuer.issuer}' }  with insecureAllowLocalhostHttp: true`,
        '',
        'Then: oauth-wag mint --aud <as-issuer> --scope "tickets:read"',
        '',
      ].join('\n'),
    );
    await new Promise<void>((done) => {
      const stop = (): void => void server.close().then(done);
      process.once('SIGINT', stop);
      process.once('SIGTERM', stop);
    });
    return 0;
  }

  if (cmd === 'mint') {
    const { values } = parseArgs({
      args: rest,
      options: {
        ...COMMON,
        aud: { type: 'string', multiple: true },
        sub: { type: 'string' },
        scope: { type: 'string' },
        jti: { type: 'string' },
        'agent-id': { type: 'string' },
        workspace: { type: 'string' },
        'aud-tenant': { type: 'string' },
        lifetime: { type: 'string' },
        expired: { type: 'boolean' },
        'bad-typ': { type: 'boolean' },
        hs256: { type: 'boolean' },
        'alg-none': { type: 'boolean' },
        'nbf-future': { type: 'boolean' },
        'long-lived': { type: 'boolean' },
        'jwk-inject': { type: 'boolean' },
        'jku-inject': { type: 'boolean' },
        'unknown-kid': { type: 'boolean' },
        'bad-signature': { type: 'boolean' },
        replay: { type: 'boolean' },
      },
    });
    if (!values.aud?.length) throw new Error('--aud <as-issuer> is required (repeat it to build an aud array)');
    const issuer = await loadIssuer(values.issuer, values['key-file'], false);
    const opts: MintOptions = {
      aud: values.aud.length === 1 ? values.aud[0]! : values.aud,
      ...(values.sub ? { sub: values.sub } : {}),
      ...(values.scope ? { scope: values.scope } : {}),
      ...(values.jti || values.replay ? { jti: values.jti ?? 'oauth-wag-replay-fixed-jti' } : {}),
      ...(values['agent-id'] ? { agentId: values['agent-id'] } : {}),
      ...(values.workspace ? { workspace: values.workspace } : {}),
      ...(values['aud-tenant'] ? { audTenant: values['aud-tenant'] } : {}),
      ...(values.lifetime ? { lifetimeSeconds: Number(values.lifetime) } : {}),
      expired: values.expired,
      badTyp: values['bad-typ'],
      hs256: values.hs256,
      algNone: values['alg-none'],
      nbfFuture: values['nbf-future'],
      longLived: values['long-lived'],
      jwkInject: values['jwk-inject'],
      jkuInject: values['jku-inject'],
      unknownKid: values['unknown-kid'],
      badSignature: values['bad-signature'],
    };
    process.stdout.write(`${await issuer.mint(opts)}\n`);
    return 0;
  }

  if (cmd === 'check') {
    const { values, positionals } = parseArgs({
      args: rest,
      allowPositionals: true,
      options: {
        ...COMMON,
        resource: { type: 'string' },
        aud: { type: 'string' },
        scope: { type: 'string' },
        'forbidden-scope': { type: 'string' },
        'forbidden-resource': { type: 'string' },
        json: { type: 'boolean' },
      },
    });
    const endpoint = positionals[0];
    if (!endpoint || !values.resource) throw new Error('usage: oauth-wag check <token-endpoint> --resource <url>');
    const issuer = await loadIssuer(values.issuer, values['key-file'], false);
    const results = await runChecks({
      tokenEndpoint: endpoint,
      issuer,
      resource: values.resource,
      ...(values.aud ? { aud: values.aud } : {}),
      ...(values.scope ? { scope: values.scope } : {}),
      ...(values['forbidden-scope'] ? { forbiddenScope: values['forbidden-scope'] } : {}),
      ...(values['forbidden-resource'] ? { forbiddenResource: values['forbidden-resource'] } : {}),
    });
    const failed = results.filter((r) => !r.pass).length;
    if (values.json) process.stdout.write(`${JSON.stringify(results, null, 2)}\n`);
    else {
      for (const r of results) process.stdout.write(`${r.pass ? 'PASS' : 'FAIL'}  [rule ${String(r.step).padStart(2)}] ${r.name}${r.pass ? '' : `\n        ${r.detail}`}\n`);
      process.stdout.write(`\n${results.length - failed}/${results.length} passed\n`);
    }
    return failed === 0 ? 0 : 1;
  }

  process.stderr.write(`Unknown command: ${cmd}\n\n${USAGE}`);
  return 2;
}

main(process.argv.slice(2)).then(
  (code) => process.exit(code),
  (err: unknown) => {
    process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(1);
  },
);
