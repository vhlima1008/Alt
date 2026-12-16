import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { resolve } from 'node:path';
import { createServer } from 'node:net';
import { once } from 'node:events';
import { lookup, type Query } from '../src/core';

const query: Query = {
  value: '203.0.113.42',
  type: 'ip',
  sources: 'all',
  demo: true,
};
const run = (entry: string, args: string[], env: NodeJS.ProcessEnv = {}) =>
  spawnSync(process.execPath, [resolve('dist', entry, 'index.js'), ...args], {
    cwd: '/tmp',
    encoding: 'utf8',
    env: { ALT_ENV_FILE: resolve('.env.example'), ...env },
    timeout: 5000,
  });
test('CLI isolada do servidor, JSON e validação antes de consultar', () => {
  const args = ['-ip', query.value, '--all-sources', '--demo', '--json'];
  const ok = run('cli', args);
  assert.equal(ok.status, 0);
  assert.equal(JSON.parse(ok.stdout).results.length, 6);
  assert.equal(run('cli', args, { ALT_CLI_ENABLED: 'false' }).status, 2);
  assert.equal(run('cli', ['-ip', '192.168.277.1', '--all-sources']).status, 2);
  assert.equal(run('cli', ['-ip', query.value, '--all-sources']).status, 2);
  assert.equal(
    run('cli', [
      '-ip',
      query.value,
      '--demo',
      '--source',
      'otx',
      '--all-sources',
    ]).status,
    2,
  );
  assert.equal(run('server', []).status, 0);
  assert.equal(
    run('server', [], { ALT_SERVER_ENABLED: 'true', ALT_API_TOKENS: '' })
      .status,
    1,
  );
});
test('filtra fontes e tipos, isola erro e não expõe chaves', async (t) => {
  const calls: string[] = [];
  t.mock.method(globalThis, 'fetch', async (url: string) => {
    calls.push(url);
    if (url.includes('virustotal')) throw Error('credential-test');
    return Response.json({ pulse_info: { count: 3 } });
  });
  const env = {
    VIRUSTOTAL_API_KEY: 'credential-test',
    OTX_API_KEY: 'mock',
    GREYNOISE_API_KEY: 'mock',
  };
  const q: Query = { type: 'domain', value: 'example.org', sources: 'all' };
  const result = await lookup(q, env);
  assert.deepEqual(
    result.results.map((r) => [r.source, r.ok]),
    [
      ['virustotal', false],
      ['otx', true],
    ],
  );
  assert.ok(!JSON.stringify(result).includes('credential-test'));
  await assert.rejects(lookup({ ...q, sources: ['greynoise'] }, env));
  await assert.rejects(lookup({ ...q, sources: ['otx', 'unknown'] }, env));
  await assert.rejects(lookup({ ...q, value: 'bad/file' }, env));
  await assert.rejects(lookup({ ...q, type: 'hash', value: 'abc' }, env));
  await lookup(query, env);
  assert.equal(calls.length, 2);
});
test('HTTP autenticado, com CLI desativada, aceita dois clientes', async (t) => {
  process.env.ALT_ENV_FILE = resolve('.env.example');
  const socket = createServer();
  socket.listen(0, '127.0.0.1');
  await once(socket, 'listening');
  const addr = socket.address();
  assert.ok(addr && typeof addr !== 'string');
  const port = addr.port;
  socket.close();
  await once(socket, 'close');
  const tokens = [
    randomBytes(32).toString('hex'),
    randomBytes(32).toString('hex'),
  ];
  Object.assign(process.env, {
    ALT_PORT: String(port),
    ALT_HOST: '127.0.0.1',
    ALT_SERVER_ENABLED: 'true',
    ALT_CLI_ENABLED: 'false',
    ALT_API_TOKENS: tokens.join(','),
  });
  const { start } = await import('../src/server/index.js');
  const app = await start();
  assert.ok(app);
  t.after(async () => {
    await app.close();
  });
  const url = 'http://127.0.0.1:' + port;
  assert.equal((await fetch(url + '/health')).status, 200);
  assert.equal((await fetch(url + '/v1/sources')).status, 401);
  for (const token of tokens) {
    const headers = {
      authorization: 'Bearer ' + token,
      'content-type': 'application/json',
    };
    const resp = await fetch(url + '/v1/lookup', {
      method: 'POST',
      headers,
      body: JSON.stringify(query),
    });
    assert.equal(resp.status, 200);
    assert.equal((await resp.json()).results.length, 6);
    assert.equal(
      (
        await fetch(url + '/v1/lookup', {
          method: 'POST',
          headers,
          body: JSON.stringify({ ...query, value: '192.168.277.1' }),
        })
      ).status,
      400,
    );
  }
});
