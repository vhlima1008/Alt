import { stripVTControlCharacters } from 'node:util';
import { InputError } from '../core';
import { lookupCves, type CveQuery } from '../core/cves';

export const cveHelp = `Uso: alt cve [CVE-ID] [opções]

      --latest           Usar a release mais recente
      --release TAG      Selecionar uma release do GitHub
      --schema VERSÃO    Filtrar pela versão do esquema JSON
  -s, --search-by TEXTO  Buscar em campos do registro
  -a, --assigner CNA     Filtrar pelo publicador
      --since PERÍODO    Janela relativa (24h, 2d, 1w)
      --from DATA        Data inicial inclusiva (YYYY-MM-DD UTC)
      --to DATA          Data final inclusiva (YYYY-MM-DD UTC)
  -n, --limit N          Limitar resultados (padrão: 20)
  -j, --json             Emitir JSON
  -h, --help             Mostrar ajuda

Exemplo: alt cve --assigner microsoft --since 2d -n 10`;

function utcDate(value: string) {
  const time = Date.parse(value);
  if (
    !/^\d{4}-\d{2}-\d{2}$/.test(value) ||
    !Number.isFinite(time) ||
    new Date(time).toISOString().slice(0, 10) !== value
  )
    throw new InputError('Use uma data UTC válida no formato YYYY-MM-DD.');
  return time;
}

export function parseCveArgs(args: string[], now = Date.now()): CveQuery {
  const query: CveQuery = { limit: 20 };
  const seen = new Set<string>();
  function once(key: string) {
    if (seen.has(key))
      throw new InputError('Filtro repetido ou conflitante: ' + key);
    seen.add(key);
  }
  const aliases: Record<string, string> = {
    '-s': '--search-by',
    '-a': '--assigner',
    '-n': '--limit',
  };
  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token === '--json' || token === '-j') continue;
    if (/^CVE-\d{4}-\d{4,}$/i.test(token)) {
      once('ID');
      query.id = token.toUpperCase();
      continue;
    }
    const separator = token.indexOf('=');
    const flag = separator < 0 ? token : token.slice(0, separator);
    const arg = aliases[flag] ?? flag;
    const inlineValue = separator < 0 ? undefined : token.slice(separator + 1);
    function readValue() {
      const value = inlineValue ?? args[i + 1];
      if (!value?.trim() || value.startsWith('-'))
        throw new InputError('Informe um valor para ' + arg + '.');
      if (inlineValue === undefined) i++;
      return value;
    }
    const legacyPeriod = /^--([1-9]\d*[hdw])$/.exec(token);
    if (arg === '--since' || legacyPeriod) {
      once('período relativo');
      const relative = /^([1-9]\d*)([hdw])$/.exec(
        legacyPeriod?.[1] ?? readValue(),
      );
      if (!relative) throw new InputError('Use um período como 24h, 2d ou 1w.');
      const unit = { h: 3600000, d: 86400000, w: 604800000 }[relative[2]]!;
      const elapsed = Number(relative[1]) * unit;
      if (!Number.isSafeInteger(elapsed) || elapsed > now)
        throw new InputError('Período relativo inválido.');
      query.from = now - elapsed;
      query.to = now + 1;
      continue;
    }
    const schema = /^--(5\.\d+\.\d+)$/.exec(arg);
    if (inlineValue === undefined && (arg === '--latest' || schema)) {
      once(schema ? 'schema' : 'release');
      if (schema) query.schema = schema[1];
      else query.release = 'latest';
      continue;
    }
    const match = /^--(release|schema|assigner|search-by|limit|from|to)$/.exec(
      arg,
    );
    if (!match) throw new InputError('Opção inválida. Veja alt cve --help.');
    const key = match[1];
    const value = readValue();
    once(key);
    switch (key) {
      case 'release':
        query.release = value;
        break;
      case 'schema':
        if (!/^5\.\d+\.\d+$/.test(value))
          throw new InputError('Versão de esquema inválida.');
        query.schema = value;
        break;
      case 'assigner':
        query.assigner = value.trim();
        break;
      case 'search-by':
        query.search = value.trim();
        break;
      case 'limit':
        query.limit = /^\d+$/.test(value) ? Number(value) : NaN;
        break;
      case 'from':
        query.from = utcDate(value);
        break;
      case 'to':
        query.to = utcDate(value) + 86400000;
        break;
    }
  }
  if (
    (seen.has('período relativo') && (seen.has('from') || seen.has('to'))) ||
    (query.from !== undefined &&
      query.to !== undefined &&
      query.from >= query.to)
  )
    throw new InputError('Período inválido ou conflitante.');
  return query;
}

export async function runCves(args: string[]) {
  if (args.includes('--help') || args.includes('-h'))
    return console.log(cveHelp);
  const data = await lookupCves(parseCveArgs(args));
  if (args.includes('--json') || args.includes('-j'))
    return console.log(JSON.stringify(data));
  console.log(
    'Alt CVE · ' + data.ref + ' · ' + data.results.length + ' de ' + data.total,
  );
  for (const item of data.results) {
    const line = [
      item.id,
      item.published?.slice(0, 10),
      item.assigner,
      item.title,
    ]
      .filter(Boolean)
      .join(' · ');
    console.log(
      stripVTControlCharacters(line).replace(/[\p{Cc}\p{Cf}]/gu, ' '),
    );
    console.log('  ' + item.url);
  }
}
