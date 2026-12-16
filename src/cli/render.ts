import width from 'string-width';
import wrap from 'wrap-ansi';
import { stripVTControlCharacters } from 'node:util';
import type { lookup, Result } from '../core';

type Lookup = Awaited<ReturnType<typeof lookup>>;
type Options = {
  columns: number;
  color: boolean;
  compact?: boolean;
  details?: boolean;
};
const palette = { red: 91, orange: 33, blue: 96, green: 32, grey: 90 };
const badges = { red: '!', orange: '▲', blue: 'i', green: '✓', grey: '?' };
type Tone = keyof typeof palette;

/** Provider text must never issue terminal commands or move the cursor. */
function safe(value: unknown) {
  return stripVTControlCharacters(String(value)).replace(
    /[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g,
    ' ',
  );
}
function lines(value: string, n: number) {
  return wrap(value, n, { hard: true, trim: true }).split('\n');
}
function pad(s: string, n: number) {
  return s + ' '.repeat(Math.max(0, n - width(s)));
}

/** Keep metrics in their original units. A mention count is not a risk score. */
function metric(item: Result) {
  if (!item.ok) return item.error;
  const f = item.report.fields;
  switch (item.source) {
    case 'virustotal':
      return (
        f.Malicioso +
        (f.Malicioso === 1 ? ' malicioso' : ' maliciosos') +
        ' · ' +
        f.Suspeito +
        (f.Suspeito === 1 ? ' suspeito' : ' suspeitos')
      );
    case 'abuseipdb':
      return 'abuso ' + f['Confiança de abuso'];
    case 'greynoise':
      return safe(f.Classificação);
    case 'otx':
      return f['Pulses relacionados'] + ' pulses';
    case 'threatfox':
      return f.Correspondências + ' registros';
    case 'urlhaus':
      return f['URLs associadas'] + ' URLs';
    default:
      return item.report.alert.label;
  }
}

/** Measure rendered cells, never UTF-16 length or ANSI escape bytes. */
export function render(data: Lookup, options: Options) {
  const n = Math.max(16, Math.min(84, options.columns || 80));
  const paint = (code: number, s: string) =>
    options.color ? '\x1b[' + code + 'm' + s + '\x1b[0m' : s;
  const tint = (tone: Tone, s: string) => paint(palette[tone], s);
  const out: string[] = [];
  const time = data.queriedAt.slice(0, 16).replace('T', ' ') + ' UTC';
  if (!options.compact && n >= 49) {
    out.push(
      tint('blue', '  ▄▀█  █    ▀█▀') +
        '   ' +
        paint(1, 'ALT') +
        '  /  ' +
        time,
      tint('blue', '  █▀█  █▄▄   █ ') +
        '   ' +
        data.type.toUpperCase() +
        '  ' +
        paint(1, safe(data.value)),
    );
    // A hash or domain may be wider than the logo's second line.
    if (width(out[1]) > n) {
      out[1] =
        tint('blue', '  █▀█  █▄▄   █ ') + '   ' + data.type.toUpperCase();
      out.push(...lines(safe(data.value), n).map((s) => paint(1, s)));
    }
  } else
    out.push(
      ...lines(
        'ALT  /  ' + data.type.toUpperCase() + '  ' + safe(data.value),
        n,
      ).map((s) => paint(1, s)),
    );
  if (data.demo)
    out.push(
      ...lines('DEMONSTRAÇÃO · DADOS FICTÍCIOS', n).map((s) =>
        tint('orange', s),
      ),
    );
  out.push('');
  let row = '';
  for (const item of data.results) {
    const tone = item.ok ? item.report.alert.tone : 'red';
    const text =
      (item.ok ? badges[tone] : '×') +
      ' ' +
      item.name +
      '  ' +
      safe(metric(item));
    if (row && width(row) + 3 + width(text) > n) {
      out.push(row);
      row = '';
    }
    if (width(text) > n) {
      out.push(...lines(text, n).map((s) => tint(tone, s)));
      continue;
    }
    row += (row ? '   ' : '') + tint(tone, text);
  }
  if (row) out.push(row);
  if (options.compact) return out.join('\n');
  for (const item of data.results) {
    const tone = item.ok ? item.report.alert.tone : 'red';
    const border = (s: string) => tint(tone, s);
    // Fit each panel to its contents, leaving room for a full paragraph only
    // in detail mode. Never widen a panel beyond the terminal.
    const entries = item.ok ? Object.entries(item.report.fields) : [];
    const labelWidth = Math.max(0, ...entries.map(([key]) => width(key))) + 3;
    const box = Math.min(
      n,
      options.details
        ? 76
        : Math.max(
            38,
            item.ok
              ? width(item.report.alert.label) + 7
              : width(item.error) + 6,
            ...entries.map(([, v]) => labelWidth + width(safe(v)) + 4),
          ),
    );
    const inner = box - 4;
    const title = '─ ' + item.name + ' ';
    out.push('');
    out.push(
      border(
        '╭' +
          (width(title) <= box - 2
            ? title + '─'.repeat(box - 2 - width(title))
            : '─'.repeat(box - 2)) +
          '╮',
      ),
    );
    function line(s: string) {
      out.push(border('│') + ' ' + pad(s, inner) + ' ' + border('│'));
    }
    function paragraph(s: string, code: number) {
      for (const part of lines(safe(s), inner)) line(paint(code, part));
    }
    if (width(title) > box - 2) paragraph(item.name, 1);
    if (!item.ok) paragraph('× ' + item.error, 91);
    else {
      const { alert, summary } = item.report;
      paragraph(badges[tone] + '  ' + alert.label, palette[tone]);
      for (const [key, value] of entries) {
        if (inner - labelWidth < 10) {
          paragraph(key, 1);
          paragraph('  ' + safe(value), 0);
          continue;
        }
        const parts = lines(safe(value), inner - labelWidth);
        parts.forEach((part, i) =>
          line(paint(1, pad(i ? '' : key, labelWidth)) + part),
        );
      }
      if (options.details) {
        line('');
        paragraph(summary, 0);
        if (alert.task) paragraph('[ ] ' + alert.task, 36);
      }
    }
    out.push(border('╰' + '─'.repeat(box - 2) + '╯'));
  }
  return out.join('\n');
}
