#!/usr/bin/env node
import { enabled } from '../config';
import { catalog, lookup, InputError, type Query } from '../core';
import { render } from './render';
const version: string = require('../../package.json').version;
const help = `Alt • reputação de indicadores
  alt -ip <IP> --all-sources
  alt -domain <domínio> --source virustotal,otx
  alt -hash <hash> --source threatfox --json
  alt -ip 203.0.113.42 --all-sources --demo
  alt --list-sources [--json]
  --version     Versão instalada.
  --compact     Exibe apenas o resumo por fonte.
  --details     Inclui interpretação e tarefas de triagem.
  --no-color    Desativa cores e negrito.
  --json        Saída estruturada para scripts.
  --demo usa dados fictícios locais, sem consultar serviços.
  --all-sources envia o indicador a cada fonte configurada e compatível.`;
const args = process.argv.slice(2);
const json = args.includes('--json');
const compact = args.includes('--compact');
const details = args.includes('--details');
async function main() {
  if (args.length === 1 && ['-V', '--version'].includes(args[0]))
    return console.log('Alt ' + version);
  if (!enabled('CLI'))
    throw new InputError('CLI desativada em ALT_CLI_ENABLED.');
  if (!args.length || args.includes('--help') || args.includes('-h'))
    return console.log(help);
  if (Number(json) + Number(compact) + Number(details) > 1)
    throw new InputError('Escolha apenas um formato de saída.');
  if (
    args.includes('--list-sources') &&
    args.every((a) => ['--list-sources', '--json'].includes(a))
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
    const a = args[i];
    if (['--json', '--compact', '--details', '--no-color'].includes(a))
      continue;
    if (a === '--demo') {
      demo = true;
      continue;
    }
    if (a === '--all-sources' && !sources) {
      sources = 'all';
      continue;
    }
    if (a === '--source' && !sources) {
      sources = (args[++i] ?? '').split(',');
      continue;
    }
    if (/^--?(ip|domain|hash)$/.test(a) && !type) {
      type = a.replace(/^-+/, '') as Query['type'];
      value = args[++i] ?? '';
      continue;
    }
    throw new InputError('Argumentos inválidos. Veja alt --help.');
  }
  if (!type || !sources)
    throw new InputError('Informe o tipo e as fontes. Veja alt --help.');
  const data = await lookup({ type, value, sources, demo });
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
    e instanceof InputError
      ? e.message
      : 'Falha ao iniciar o Alt. Verifique a configuração.';
  console.error(json ? JSON.stringify({ error }) : error);
  process.exitCode = 2;
});
