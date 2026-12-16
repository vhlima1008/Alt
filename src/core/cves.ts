import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import type { ReadableStream } from 'node:stream/web';
import { list } from 'tar';
import { InputError } from './index';

const repository = 'CVEProject/cvelistV5';
const archive = 'https://codeload.github.com/' + repository + '/tar.gz/';
const idPattern = /^CVE-(\d{4})-(\d{4,})$/;
export type CveQuery = {
  release?: string;
  schema?: string;
  assigner?: string;
  search?: string;
  id?: string;
  from?: number;
  to?: number;
  limit: number;
};
type RecordFile = {
  dataVersion?: string;
  cveMetadata?: {
    cveId: string;
    state: string;
    assignerShortName?: string;
    datePublished?: string;
  };
  containers?: {
    cna?: {
      title?: string;
      descriptions?: { value: string }[];
      affected?: { vendor?: string; product?: string }[];
    };
  };
};
export class CveSourceError extends Error {}
async function download(url: string) {
  let response: Response;
  try {
    response = await fetch(url, { signal: AbortSignal.timeout(300_000) });
  } catch {
    throw new CveSourceError(
      'Falha de conexão com o repositório oficial de CVEs.',
    );
  }
  if (!response.ok)
    throw new CveSourceError(
      'GitHub respondeu com HTTP ' + response.status + '.',
    );
  return response;
}

export async function lookupCves(query: CveQuery) {
  if (query.id && !idPattern.test(query.id))
    throw new InputError('ID de CVE inválido.');
  if (
    query.release &&
    !/^(latest|cve_\d{4}-\d{2}-\d{2}_\d{4}Z)$/.test(query.release)
  )
    throw new InputError('Informe uma tag de release do cvelistV5.');
  if (!Number.isInteger(query.limit) || query.limit < 1 || query.limit > 1000)
    throw new InputError('O limite deve estar entre 1 e 1000.');
  let release = query.release;
  if (release === 'latest') {
    const data = await (
      await download(
        'https://api.github.com/repos/' + repository + '/releases/latest',
      )
    ).json();
    release = data.tag_name;
    if (!release || !/^cve_\d{4}-\d{2}-\d{2}_\d{4}Z$/.test(release))
      throw new CveSourceError(
        'O GitHub retornou uma tag de release inesperada.',
      );
  }
  const ref = release ? 'refs/tags/' + release : 'refs/heads/main';
  const matches: {
    id: string;
    assigner?: string;
    published?: string;
    schema?: string;
    title?: string;
    url: string;
  }[] = [];
  const includes = (value: string | undefined, term: string) =>
    value?.toLowerCase().includes(term.toLowerCase());
  const accept = (record: RecordFile, path: string) => {
    const m = record.cveMetadata;
    if (
      !m ||
      m.state !== 'PUBLISHED' ||
      (query.schema && record.dataVersion !== query.schema)
    )
      return;
    if (query.assigner && !includes(m.assignerShortName, query.assigner))
      return;
    const date = Date.parse(m.datePublished ?? '');
    if (
      (query.from !== undefined && !(date >= query.from)) ||
      (query.to !== undefined && !(date < query.to))
    )
      return;
    const cna = record.containers?.cna;
    if (
      query.search &&
      ![
        m.cveId,
        m.assignerShortName,
        cna?.title,
        ...(cna?.descriptions ?? []).map((d) => d.value),
        ...(cna?.affected ?? []).flatMap((a) => [a.vendor, a.product]),
      ].some((value) => includes(value, query.search!))
    )
      return;
    matches.push({
      id: m.cveId,
      assigner: m.assignerShortName,
      published: m.datePublished,
      schema: record.dataVersion,
      title: cna?.title,
      url: 'https://github.com/' + repository + '/blob/' + ref + '/' + path,
    });
  };
  if (query.id) {
    const [, year, number] = idPattern.exec(query.id)!;
    const path =
      'cves/' +
      year +
      '/' +
      (number.slice(0, -3).replace(/^0+/, '') || '0') +
      'xxx/' +
      query.id +
      '.json';
    accept(
      await (
        await download(
          'https://raw.githubusercontent.com/' +
            repository +
            '/' +
            ref +
            '/' +
            path,
        )
      ).json(),
      path,
    );
  } else {
    const response = await download(archive + ref);
    if (!response.body)
      throw new CveSourceError('O arquivo oficial chegou sem conteúdo.');
    const parser = list({
      strict: true,
      noResume: true,
      filter: (path) =>
        /\/cves\/\d{4}\/\d+xxx\/CVE-\d{4}-\d+\.json$/.test(path),
      onReadEntry(entry) {
        const chunks: Buffer[] = [];
        entry.on('data', (chunk) => chunks.push(Buffer.from(chunk)));
        entry.on('end', () => {
          try {
            accept(
              JSON.parse(Buffer.concat(chunks).toString('utf8')),
              entry.path.slice(entry.path.indexOf('/') + 1),
            );
          } catch {
            parser.abort(new Error('Registro CVE inválido'));
          }
        });
        entry.resume();
      },
    });
    try {
      await pipeline(Readable.fromWeb(response.body as ReadableStream), parser);
    } catch {
      throw new CveSourceError(
        'Não foi possível ler o arquivo oficial de CVEs por completo.',
      );
    }
  }
  matches.sort(
    (a, b) =>
      (Date.parse(b.published ?? '') || 0) -
        (Date.parse(a.published ?? '') || 0) || a.id.localeCompare(b.id),
  );
  return { ref, total: matches.length, results: matches.slice(0, query.limit) };
}
