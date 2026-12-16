import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
// The installer sets this constant only for the standalone CLI.
// Never discover credentials from the caller's current working directory.
declare const __ALT_CONFIG__: string | undefined;
const configFile =
  typeof __ALT_CONFIG__ === 'string'
    ? __ALT_CONFIG__
    : resolve(__dirname, '../.env');
const path = process.env.ALT_ENV_FILE || configFile;
if (existsSync(path)) process.loadEnvFile(path);
else if (process.env.ALT_ENV_FILE) throw Error('ALT_ENV_FILE não encontrado');
export function enabled(mode: 'CLI' | 'SERVER') {
  const v = process.env['ALT_' + mode + '_ENABLED'];
  if (v === undefined) return mode === 'CLI';
  if (v !== 'true' && v !== 'false')
    throw Error('Configuração inválida para ' + mode);
  return v === 'true';
}
