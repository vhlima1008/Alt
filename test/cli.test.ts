import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import {
  mkdtempSync,
  existsSync,
  statSync,
  writeFileSync,
  readFileSync,
  rmSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import width from 'string-width';
import { stripVTControlCharacters } from 'node:util';
import { render } from '../src/cli/render';
import { lookup } from '../src/core';

const query = {
  type: 'ip',
  value: '203.0.113.42',
  sources: 'all',
  demo: true,
} as const;
test('panels fit the terminal, including ANSI styling and long hash values', async () => {
  const data = await lookup(query, {});
  for (const columns of [18, 32, 45, 49, 60, 80, 120]) {
    const output = render(
      { ...data, value: 'a'.repeat(64), type: 'hash' },
      { columns, color: true, details: true },
    );
    assert.match(output, /\x1b\[/);
    for (const line of output.split('\n'))
      assert.ok(width(line) <= columns, stripVTControlCharacters(line));
    assert.equal(
      stripVTControlCharacters(output),
      render(
        { ...data, value: 'a'.repeat(64), type: 'hash' },
        { columns, color: false, details: true },
      ),
    );
  }
});
test('compact output is plain and detailed output neutralizes terminal commands', async () => {
  const data = structuredClone(await lookup(query, {}));
  const item = data.results[0];
  assert.ok(item.ok);
  item.report.fields['Provedor'] = '\x1b[2JTeste\r\nNome';
  const out = render(data, { columns: 60, color: false, details: true });
  assert.doesNotMatch(out, /\x1b|\r/);
  assert.match(out, /Teste  Nome/);
  assert.match(out, /\[ \]/);
  assert.doesNotMatch(
    render(data, { columns: 60, color: false, compact: true }),
    /╭|\[ \]/,
  );
});
test('partial failures show the HTTP status without leaking the response', async (t) => {
  t.mock.method(
    globalThis,
    'fetch',
    async () => new Response('secret-example', { status: 429 }),
  );
  const data = await lookup({ ...query, demo: false }, { OTX_API_KEY: 'mock' });
  const out = render(data, { columns: 80, color: false });
  assert.match(out, /HTTP 429/);
  assert.doesNotMatch(out, /secret-example/);
});
test('isolated installation, upgrade and uninstall preserve private configuration', (t) => {
  const home = mkdtempSync(join(tmpdir(), 'alt-test-'));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const env = { HOME: home };
  const install = (action: string) =>
    execFileSync(process.execPath, ['scripts/install-cli.mjs', action], {
      env,
      stdio: 'pipe',
    });
  const bin = join(home, '.local/bin/alt'),
    conf = join(home, '.config/alt/.env');
  install('install');
  assert.equal(statSync(conf).mode & 0o777, 0o600);
  writeFileSync(conf, 'ALT_CLI_ENABLED=true\n# preserve\n');
  install('install');
  const out = execFileSync(
    bin,
    ['-ip', query.value, '--demo', '--all-sources', '--json'],
    { cwd: home, env, encoding: 'utf8' },
  );
  assert.equal(JSON.parse(out).results.length, 6);
  install('uninstall');
  assert.ok(!existsSync(bin));
  assert.match(readFileSync(conf, 'utf8'), /preserve/);
  writeFileSync(bin, 'foreign executable');
  assert.throws(() => install('install'));
  assert.equal(readFileSync(bin, 'utf8'), 'foreign executable');
});
