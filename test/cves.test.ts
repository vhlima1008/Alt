import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { create } from 'tar';
import { parseCveArgs } from '../src/cli/cves';
import { lookupCves } from '../src/core/cves';

test('relative and absolute CVE filters use UTC publication dates', () => {
  const now = Date.parse('2026-12-16T15:00:00Z');
  assert.equal(parseCveArgs(['--24h'], now).from, now - 86400000);
  assert.equal(parseCveArgs(['--1w'], now).from, now - 7 * 86400000);
  assert.equal(parseCveArgs(['--to=2026-12-16']).to, Date.parse('2026-12-17'));
  assert.throws(() => parseCveArgs(['--from=2026-02-30']));
  assert.throws(() => parseCveArgs(['--2d', '--to=2026-12-16']));
  assert.throws(() =>
    parseCveArgs(['--latest', '--release=cve_2026-12-16_1500Z']),
  );
});

test('official archive format supports streaming, combined filters and sorting before limiting', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'alt-cve-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const prefix = 'repo/cves/2026/1xxx/';
  await mkdir(join(dir, prefix), { recursive: true });
  for (const [index, assigner, day] of [
    [1001, 'microsoft', '01'],
    [1002, 'example', '02'],
    [1003, 'microsoft', '03'],
  ]) {
    const cveId = 'CVE-2026-' + index;
    await writeFile(
      join(dir, prefix, cveId + '.json'),
      JSON.stringify({
        dataVersion: '5.1.1',
        cveMetadata: {
          cveId,
          state: 'PUBLISHED',
          assignerShortName: assigner,
          datePublished: '2026-12-' + day + 'T12:00:00Z',
        },
        containers: { cna: { affected: [{ product: 'Example Product' }] } },
      }),
    );
  }
  const file = join(dir, 'data.tgz');
  await create({ cwd: dir, file, gzip: true }, ['repo']);
  const bytes = await readFile(file);
  t.mock.method(globalThis, 'fetch', async (url: string) => {
    if (url.endsWith('/latest'))
      return Response.json({ tag_name: 'cve_2026-12-16_1500Z' });
    assert.match(url, /\/refs\/tags\/cve_2026-12-16_1500Z$/);
    return new Response(new Uint8Array(bytes));
  });
  const result = await lookupCves(
    parseCveArgs([
      '--latest',
      '--5.1.1',
      '--assigner=microsoft',
      '--search-by=example product',
      '--from=2026-12-01',
      '--to=2026-12-03',
      '--limit=1',
    ]),
  );
  assert.equal(result.total, 2);
  assert.deepEqual(
    result.results.map((r) => r.id),
    ['CVE-2026-1003'],
  );
});
