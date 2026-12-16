import { isIP } from 'node:net';
import { ProviderHttpError, engines, kind, type Indicator } from './engines';
import type { Report } from './reports';

export class InputError extends Error {}
export interface Query {
  type: 'ip' | 'hash' | 'domain';
  value: string;
  sources: 'all' | string[];
  demo?: boolean;
}
export type Result = { source: string; name: string } & (
  { ok: true; report: Report } | { ok: false; error: string }
);
export function catalog(env: NodeJS.ProcessEnv = process.env) {
  return engines.map(({ id, name, accepts, key }) => ({
    id,
    name,
    accepts,
    configured: Boolean(env[key]?.trim()),
  }));
}
function parse(q: Query): Indicator {
  if (
    !q ||
    typeof q.value !== 'string' ||
    !q.value ||
    q.value.length > 253 ||
    !['ip', 'domain', 'hash'].includes(q.type) ||
    (q.demo !== undefined && typeof q.demo !== 'boolean')
  )
    throw new InputError('Consulta inválida.');
  try {
    if (q.value.includes('%') || kind(q.value) !== q.type) throw Error();
  } catch {
    throw new InputError('Indicador inválido para o tipo ' + q.type + '.');
  }
  if (q.type === 'ip') return isIP(q.value) === 4 ? 'ipv4' : 'ipv6';
  if (q.type === 'domain') return 'domain';
  return q.value.length === 32
    ? 'md5'
    : q.value.length === 40
      ? 'sha1'
      : 'sha256';
}
export async function lookup(q: Query, env: NodeJS.ProcessEnv = process.env) {
  const subtype = parse(q);
  const demo = q.demo === true;
  if (demo && q.value !== '203.0.113.42')
    throw new InputError('Use 203.0.113.42 na demonstração.');
  const requested = q.sources;
  if (
    requested !== 'all' &&
    (!Array.isArray(requested) ||
      !requested.length ||
      requested.some((id) => !engines.some((e) => e.id === id)))
  )
    throw new InputError('Selecione fontes válidas ou todas as fontes.');
  const chosen = engines.filter((e) =>
    requested === 'all'
      ? (demo || env[e.key]?.trim()) && e.accepts.includes(subtype)
      : requested.includes(e.id),
  );
  if (!chosen.length)
    throw new InputError(
      'Nenhuma fonte configurada e compatível. Consulte alt --list-sources.',
    );
  for (const e of chosen) {
    if (!e.accepts.includes(subtype))
      throw new InputError(e.name + ' não aceita ' + subtype + '.');
    if (!demo && !env[e.key]?.trim())
      throw new InputError('Configure ' + e.key + ' para ' + e.name + '.');
  }
  const results = await Promise.all(
    chosen.map(async (e): Promise<Result> => {
      const source = { source: e.id, name: e.name };
      try {
        const report = demo
          ? e.sample
          : await e.lookup(q.value, env[e.key]!.trim());
        return { ...source, ok: true, report };
      } catch (error) {
        return {
          ...source,
          ok: false,
          error:
            error instanceof ProviderHttpError
              ? error.message
              : error instanceof Error && error.name === 'TimeoutError'
                ? 'Tempo de consulta esgotado.'
                : 'Falha na consulta ao provedor.',
        };
      }
    }),
  );
  return {
    type: q.type,
    value: q.value,
    demo,
    queriedAt: new Date().toISOString(),
    results,
  };
}
