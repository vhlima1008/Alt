import { test } from 'node:test';
import assert from 'node:assert/strict';
import { engines } from '../src/core/engines';
import { virusTotal, abuse, fox, haus, otx, grey } from '../src/core/reports';
test('distinguishes verdicts, missing results and timeouts', () => {
  const report = virusTotal({
    last_analysis_stats: {
      malicious: 1,
      suspicious: 2,
      undetected: 4,
      harmless: 3,
      timeout: 5,
    },
  });
  assert.match(report.summary, /15 motores/);
  assert.equal(report.fields['Sem veredito'], 4);
  assert.equal(report.fields['Tempo esgotado'], 5);
  assert.throws(() => virusTotal({ last_analysis_stats: {} }));
  assert.match(
    abuse({ abuseConfidenceScore: 0, totalReports: 0, numDistinctUsers: 0 })
      .summary,
    /Não houve/,
  );
  for (const report of [fox([]), haus(0), otx(0)])
    assert.match(report.summary, /não confirma/);
});
test('individual requests use the expected endpoints and preserve the source data', async (t) => {
  const stats = { malicious: 1, suspicious: 0, undetected: 3, harmless: 2 };
  const cases: [string, unknown, string][] = [
    [
      'www.virustotal.com/api/v3/ip_addresses/203.0.113.42',
      { data: { attributes: { last_analysis_stats: stats } } },
      '6 motores',
    ],
    [
      'api.abuseipdb.com/api/v2/check?maxAgeInDays=90&ipAddress=203.0.113.42',
      {
        data: {
          abuseConfidenceScore: 23,
          totalReports: 2,
          numDistinctUsers: 1,
        },
      },
      '23%',
    ],
    [
      'api.greynoise.io/v3/community/203.0.113.42',
      { noise: false, riot: true },
      'não registrou',
    ],
    [
      'otx.alienvault.com/api/v1/indicators/IPv4/203.0.113.42/general',
      { pulse_info: { count: 7 } },
      '7 publicações',
    ],
    [
      'threatfox-api.abuse.ch/api/v1/',
      { query_status: 'ok', data: [{ confidence_level: 64 }] },
      '1 correspondência',
    ],
    [
      'urlhaus-api.abuse.ch/v1/host/',
      { query_status: 'ok', url_count: '4' },
      '4 URLs',
    ],
  ];
  let i = 0;
  t.mock.method(globalThis, 'fetch', async (url: string) => {
    assert.equal(url, 'https://' + cases[i][0]);
    return Response.json(cases[i][1]);
  });
  for (const engine of engines) {
    const report = await engine.lookup('203.0.113.42', 'test');
    assert.ok(report.summary.includes(cases[i++][2]));
  }
  assert.equal(i, cases.length);
});
test('provider failures are not reported as zero matches', async (t) => {
  t.mock.method(globalThis, 'fetch', async () =>
    Response.json({ query_status: 'no_results' }, { status: 403 }),
  );
  for (const engine of engines)
    await assert.rejects(engine.lookup('203.0.113.42', 'test'));
});

test('alerts keep missing evidence distinct from explicit benign results', () => {
  const vt = (malicious: number, suspicious: number, undetected: number) =>
    virusTotal({
      last_analysis_stats: { malicious, suspicious, undetected, harmless: 2 },
    }).alert;
  assert.equal(vt(0, 0, 1).tone, 'grey');
  assert.equal(vt(0, 0, 0).tone, 'green');
  assert.equal(vt(0, 1, 0).tone, 'orange');
  assert.equal(vt(1, 0, 0).tone, 'red');
  assert.ok(vt(1, 0, 0).task);
  assert.equal(otx(100).alert.tone, 'blue');
  assert.equal(otx(100).alert.task, undefined);
  assert.equal(haus(0).alert.tone, 'grey');
  assert.equal(fox([]).alert.tone, 'grey');
  assert.equal(
    grey({ noise: true, riot: false, classification: 'unknown' }).alert.tone,
    'orange',
  );
  assert.equal(
    grey({ noise: false, riot: true, classification: 'benign' }).alert.tone,
    'green',
  );
  assert.equal(
    abuse({ abuseConfidenceScore: 99, totalReports: 1, numDistinctUsers: 1 })
      .alert.tone,
    'orange',
  );
});
