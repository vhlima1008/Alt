#!/usr/bin/env node
import { enabled } from '../config';
import { catalog, lookup, InputError, type Query } from '../core';
import { render } from './render';
import { runCves } from './cves';
import { CveSourceError } from '../core/cves';
const version: string = require('../../package.json').version;
const help = `Uso: alt <comando> [opções]

Comandos
  lookup   Consultar reputação de IP, domínio ou hash
  sources  Listar fontes e estado da configuração
  cve      Consultar registros oficiais de CVE

Opções globais
  -h, --help      Mostrar ajuda
  -V, --version   Mostrar versão
  -j, --json      Emitir JSON

Execute alt <comando> --help para ver suas opções.`;
const lookupHelp = `Uso: alt lookup (--ip IP | --domain DOMÍNIO | --hash HASH) [opções]

  -i, --ip IP           Consultar um endereço IP
  -d, --domain DOMÍNIO  Consultar um domínio
  -H, --hash HASH       Consultar um hash
  -s, --source LISTA    Selecionar fontes separadas por vírgula
  -a, --all-sources     Usar todas as fontes compatíveis (padrão)
  -j, --json            Emitir JSON
      --compact         Mostrar apenas o resumo
      --details         Incluir interpretação e tarefas
      --no-color        Desativar cores
      --demo            Usar dados de demonstração sem chamadas externas

Exemplo: alt lookup --ip 203.0.113.42 --demo`;

const raw = process.argv.slice(2);
const explicitLookup = raw[0] === 'lookup';
const args = explicitLookup ? raw.slice(1) : raw;
const json = args.includes('--json') || args.includes('-j');
const compact = args.includes('--compact');
const details = args.includes('--details');
const wantsHelp = args.includes('--help') || args.includes('-h');
const aliases: Record<string, string> = {
  '-i': '--ip',
  '-d': '--domain',
  '-H': '--hash',
  '-s': '--source',
  '-a': '--all-sources',
  '-ip': '--ip',
  '-domain': '--domain',
  '-hash': '--hash',
};

async function main() {
  if (raw.length === 1 && ['-V', '--version'].includes(raw[0]))
    return console.log('Alt ' + version);
  if (!enabled('CLI'))
    throw new InputError('CLI desativada em ALT_CLI_ENABLED.');
  if (raw[0] === 'cve') return runCves(raw.slice(1));
  const sourceCommand = raw[0] === 'sources' || raw[0] === '--list-sources';
  if (wantsHelp && sourceCommand)
    return console.log('Uso: alt sources [-j | --json] [-h | --help]');
  if (explicitLookup && (wantsHelp || !args.length))
    return console.log(lookupHelp);
  if (!args.length || wantsHelp) return console.log(help);
  if (Number(json) + Number(compact) + Number(details) > 1)
    throw new InputError('Escolha apenas um formato de saída.');
  if (
    sourceCommand &&
    raw.slice(1).every((a) => ['--json', '-j'].includes(a))
  ) {
    const list = catalog();
    return console.log(
      json
        ? JSON.stringify(list)
        : list
            .map(
              (s) =>
                s.id.padEnd(15) +
                (s.configured ? 'ativa   ' : 'sem chave') +
                '  ' +
                s.accepts.join(', '),
            )
            .join('\n'),
    );
  }
  let type: Query['type'] | undefined,
    value = '',
    sources: Query['sources'] | undefined,
    demo = false;
  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    const separator = token.indexOf('=');
    const flag = separator < 0 ? token : token.slice(0, separator);
    const a = aliases[flag] ?? flag;
    const inlineValue = separator < 0 ? undefined : token.slice(separator + 1);
    if (
      inlineValue === undefined &&
      ['--json', '-j', '--compact', '--details', '--no-color'].includes(a)
    )
      continue;
    if (a === '--demo' && inlineValue === undefined) {
      demo = true;
      continue;
    }
    if (a === '--all-sources' && !sources && inlineValue === undefined) {
      sources = 'all';
      continue;
    }
    if (
      (a === '--source' && !sources) ||
      (/^--(ip|domain|hash)$/.test(a) && !type)
    ) {
      const parameter = inlineValue ?? args[i + 1];
      if (!parameter?.trim() || parameter.startsWith('-'))
        throw new InputError('Informe um valor para ' + a + '.');
      if (inlineValue === undefined) i++;
      if (a === '--source')
        sources = parameter.split(',').map((source) => source.trim());
      else {
        type = a.slice(2) as Query['type'];
        value = parameter;
      }
      continue;
    }
    throw new InputError('Argumentos inválidos. Veja alt --help.');
  }
  if (!type || (!sources && !explicitLookup))
    throw new InputError('Informe o indicador. Veja alt lookup --help.');
  const data = await lookup({ type, value, sources: sources ?? 'all', demo });
  if (json) console.log(JSON.stringify(data));
  else
    console.log(
      render(data, {
        columns: process.stdout.columns || 80,
        color:
          Boolean(process.stdout.isTTY) &&
          process.env.NO_COLOR === undefined &&
          process.env.TERM !== 'dumb' &&
          !args.includes('--no-color'),
        compact,
        details,
      }),
    );
  if (data.results.some((r) => !r.ok)) process.exitCode = 1;
}
main().catch((e) => {
  const error =
    e instanceof InputError || e instanceof CveSourceError
      ? e.message
      : 'Falha ao iniciar o Alt. Verifique a configuração.';
  console.error(json ? JSON.stringify({ error }) : error);
  process.exitCode = 2;
});
