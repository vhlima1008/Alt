import { isIP } from 'node:net';
import {
  type Report,
  virusTotal,
  abuse,
  grey,
  otx,
  fox,
  haus,
} from './reports';
export type Indicator = 'ipv4' | 'ipv6' | 'domain' | 'md5' | 'sha1' | 'sha256';
const all: Indicator[] = ['ipv4', 'ipv6', 'domain', 'md5', 'sha1', 'sha256'];
export type Engine = {
  id: string;
  accepts: Indicator[];
  name: string;
  hint: string;
  key: string;
  sample: Report;
  lookup: (q: string, key: string) => Promise<Report>;
};
// Forward a status code only. Upstream bodies can include request data.
export class ProviderHttpError extends Error {
  constructor(status: number) {
    const reason: Record<number, string> = {
      401: 'Credencial recusada',
      403: 'Acesso negado',
      404: 'Registro não encontrado',
      429: 'Limite de consultas atingido',
    };
    super(
      'HTTP ' +
        status +
        ' · ' +
        (reason[status] ?? 'Falha na resposta do provedor'),
    );
  }
}
async function get(
  url: string,
  headers: Record<string, string>,
  body?: object,
) {
  const response = await fetch(url, {
    headers,
    redirect: 'error',
    signal: AbortSignal.timeout(9000),
    ...(body && { method: 'POST', body: JSON.stringify(body) }),
  });
  if (!response.ok) throw new ProviderHttpError(response.status);
  return response.json() as Promise<any>;
}
export function kind(q: string) {
  if (isIP(q)) return 'ip';
  if (/^(?:[a-f\d]{32}|[a-f\d]{40}|[a-f\d]{64})$/i.test(q)) return 'hash';
  if (
    q.length <= 253 &&
    /^(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.)+[a-z]{2,63}$/i.test(q)
  )
    return 'domain';
  throw Error();
}
const hint = 'IP, domínio ou hash';
export const engines: Engine[] = [
  {
    id: 'virustotal',
    accepts: all,
    name: 'VirusTotal',
    key: 'VIRUSTOTAL_API_KEY',
    hint,
    sample: virusTotal({
      last_analysis_date: 1765800000,
      last_analysis_stats: {
        malicious: 12,
        suspicious: 3,
        harmless: 61,
        undetected: 16,
        timeout: 2,
      },
    }),
    async lookup(q, k) {
      const route = { ip: 'ip_addresses', domain: 'domains', hash: 'files' }[
        kind(q)
      ];
      const a = (
        await get('https://www.virustotal.com/api/v3/' + route + '/' + q, {
          'x-apikey': k,
        })
      ).data.attributes;
      return virusTotal(a);
    },
  },
  {
    id: 'abuseipdb',
    accepts: ['ipv4', 'ipv6'],
    name: 'AbuseIPDB',
    key: 'ABUSEIPDB_API_KEY',
    hint: 'IP',
    sample: abuse({
      abuseConfidenceScore: 92,
      totalReports: 124,
      numDistinctUsers: 36,
      usageType: 'Provedor de internet',
      isp: 'Exemplo Telecom',
      domain: 'example.org',
      lastReportedAt: '2026-12-15T02:06:07Z',
    }),
    async lookup(q, k) {
      if (!isIP(q)) throw Error();
      const a = (
        await get(
          'https://api.abuseipdb.com/api/v2/check?maxAgeInDays=90&ipAddress=' +
            encodeURIComponent(q),
          { Key: k, Accept: 'application/json' },
        )
      ).data;
      return abuse(a);
    },
  },
  {
    id: 'greynoise',
    accepts: ['ipv4'],
    name: 'GreyNoise',
    key: 'GREYNOISE_API_KEY',
    hint: 'IPv4',
    sample: grey({
      classification: 'malicious',
      noise: true,
      riot: false,
      last_seen: '2026-12-15',
    }),
    async lookup(q, k) {
      if (isIP(q) !== 4) throw Error();
      const a = await get('https://api.greynoise.io/v3/community/' + q, {
        key: k,
      });
      return grey(a);
    },
  },
  {
    id: 'otx',
    accepts: all,
    name: 'AlienVault OTX',
    key: 'OTX_API_KEY',
    hint,
    sample: otx(14),
    async lookup(q, k) {
      const type = { ip: 'IPv' + isIP(q), domain: 'domain', hash: 'file' }[
        kind(q)
      ];
      const a = await get(
        'https://otx.alienvault.com/api/v1/indicators/' +
          type +
          '/' +
          q +
          '/general',
        { 'X-OTX-API-KEY': k },
      );
      return otx(a.pulse_info.count);
    },
  },
  {
    id: 'threatfox',
    accepts: all,
    name: 'ThreatFox',
    key: 'ABUSECH_API_KEY',
    hint,
    sample: fox([
      { malware_printable: 'Exemplo', confidence_level: 75 },
      { malware_printable: 'Exemplo', confidence_level: 60 },
    ]),
    async lookup(q, k) {
      const a = await get(
        'https://threatfox-api.abuse.ch/api/v1/',
        { 'Auth-Key': k, 'Content-Type': 'application/json' },
        kind(q) === 'hash'
          ? { query: 'search_hash', hash: q }
          : { query: 'search_ioc', search_term: q, exact_match: true },
      );
      if (a.query_status === 'no_result') return fox([]);
      if (a.query_status !== 'ok' || !Array.isArray(a.data)) throw Error();
      return fox(a.data);
    },
  },
  {
    id: 'urlhaus',
    accepts: ['ipv4', 'ipv6', 'domain', 'md5', 'sha256'],
    name: 'URLhaus',
    key: 'ABUSECH_API_KEY',
    hint: 'IP, domínio, MD5 ou SHA256',
    sample: haus(3),
    async lookup(q, k) {
      const hash = kind(q) === 'hash';
      if (hash && q.length === 40) throw Error();
      const field = hash
        ? q.length === 32
          ? 'md5_hash'
          : 'sha256_hash'
        : 'host';
      const r = await fetch(
        'https://urlhaus-api.abuse.ch/v1/' + (hash ? 'payload' : 'host') + '/',
        {
          method: 'POST',
          redirect: 'error',
          headers: { 'Auth-Key': k },
          body: new URLSearchParams({ [field]: q }),
          signal: AbortSignal.timeout(9000),
        },
      );
      if (!r.ok) throw new ProviderHttpError(r.status);
      const a = (await r.json()) as any;
      if (a.query_status === 'no_results') return haus(0);
      if (a.query_status !== 'ok') throw Error();
      return haus(Number(a.url_count ?? a.urls.length));
    },
  },
];
