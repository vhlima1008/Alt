/**
 * Local installation for Linux/macOS. esbuild follows only the CLI and core
 * imports. The server, source tree and provider credentials are never copied.
 */
import { build } from 'esbuild';
import { homedir } from 'node:os';
import { resolve, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { randomUUID } from 'node:crypto';
import { execFileSync } from 'node:child_process';

const root = fileURLToPath(new URL('../', import.meta.url));
const target = join(homedir(), '.local', 'bin', 'alt');
const marker = '// alt-intelligence managed CLI ';
const [action, ...args] = process.argv.slice(2);
if (!['install', 'uninstall'].includes(action) || args.length)
  throw Error('Use npm run install:cli ou npm run uninstall:cli.');
if (process.platform === 'win32')
  throw Error('No Windows, use node dist/cli/index.js.');
const stat = lstatSync(target, { throwIfNoEntry: false });
if (stat && !stat.isFile())
  throw Error('Destino ocupado por link ou diretório: ' + target);
const legacy =
  '#!/bin/sh\nexec "' +
  process.execPath +
  '" "' +
  resolve(root, 'dist/cli/index.js') +
  '" "$@"\n';
const existing = stat ? readFileSync(target, 'utf8') : '';
const signature = existing.split('\n', 2)[1] ?? '';
const managed = signature.startsWith(marker);
if (stat && !managed && existing !== legacy)
  throw Error(
    'Outro executável ocupa ' + target + '. Nenhum arquivo foi alterado.',
  );
if (action === 'uninstall') {
  if (stat) unlinkSync(target);
  console.log('CLI removida. Configuração preservada.');
  process.exit(0);
}
if (/\s/.test(process.execPath))
  throw Error('A instalação local requer um caminho do Node sem espaços.');
// Upgrades preserve the existing configuration location. Only its path is
// embedded in the executable. ALT_ENV_FILE always wins at runtime.
const config = managed
  ? JSON.parse(signature.slice(marker.length))
  : existing === legacy
    ? resolve(root, '.env')
    : join(homedir(), '.config', 'alt', '.env');
if (!existsSync(config)) {
  mkdirSync(dirname(config), { recursive: true, mode: 0o700 });
  writeFileSync(config, readFileSync(join(root, '.env.example')), {
    flag: 'wx',
    mode: 0o600,
  });
}
const bundle = await build({
  entryPoints: [join(root, 'src/cli/index.ts')],
  bundle: true,
  write: false,
  platform: 'node',
  format: 'cjs',
  target: 'node22',
  define: { __ALT_CONFIG__: JSON.stringify(config) },
  legalComments: 'eof',
});
const code = bundle.outputFiles[0].text.replace(/^#![^\n]*\n/, '');
mkdirSync(dirname(target), { recursive: true });
const tmp = target + '.' + randomUUID();
// Verify the candidate before atomically replacing a working command.
try {
  writeFileSync(
    tmp,
    '#!' +
      process.execPath +
      '\n' +
      marker +
      JSON.stringify(config) +
      '\n' +
      code,
    { flag: 'wx', mode: 0o700 },
  );
  chmodSync(tmp, 0o700);
  execFileSync(
    process.execPath,
    [tmp, '-ip', '203.0.113.42', '--demo', '--all-sources', '--json'],
    {
      env: {
        ALT_ENV_FILE: join(root, '.env.example'),
        ALT_CLI_ENABLED: 'true',
      },
    },
  );
  renameSync(tmp, target);
} finally {
  if (existsSync(tmp)) unlinkSync(tmp);
}
console.log(
  'Executável: ' + target + '\nConfiguração: ' + config + '\nTeste: alt --help',
);
