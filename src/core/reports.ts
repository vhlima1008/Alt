type Alert = {
  tone: 'red' | 'orange' | 'blue' | 'grey' | 'green';
  label: string;
  task?: string;
};
const unknown: Alert = { tone: 'grey', label: 'Sem evidência conclusiva' };
const review =
  'Conferir os registros internos e documentar a conclusão da triagem.';
export type Report = {
  alert: Alert;
  summary: string;
  fields: Record<string, string | number>;
};
function count(value: number) {
  if (!Number.isSafeInteger(value) || value < 0)
    throw Error('Contagem inválida');
  return value;
}
function date(value?: number | string | null) {
  if (!value) return 'Não informada';
  const d = new Date(typeof value === 'number' ? value * 1000 : value);
  if (!Number.isFinite(d.getTime())) return 'Não informada';
  return (
    d.toLocaleString('pt-BR', {
      dateStyle: 'short',
      timeStyle: 'short',
      timeZone: 'UTC',
    }) + ' UTC'
  );
}
export function virusTotal(data: {
  last_analysis_stats: Record<string, number>;
  last_analysis_date?: number;
}): Report {
  const stats = data.last_analysis_stats;
  const m = count(stats.malicious),
    s = count(stats.suspicious),
    h = count(stats.harmless),
    u = count(stats.undetected);
  const total = Object.values(stats).reduce((sum, v) => sum + count(v), 0);
  const timeout = stats.timeout ?? 0;
  const other = total - m - s - h - u - timeout;
  return {
    alert:
      m > 0
        ? {
            tone: 'red',
            label: 'Classificação maliciosa em pelo menos um motor',
            task: review,
          }
        : s > 0
          ? { tone: 'orange', label: 'Resultado suspeito', task: review }
          : h > 0 && h === total
            ? {
                tone: 'green',
                label: 'Todos os motores indicaram resultado inofensivo',
              }
            : unknown,
    summary:
      total === 0
        ? 'A última análise não trouxe resultados de motores.'
        : `Entre ${total} ${total === 1 ? 'motor' : 'motores'}, ${m} ${m === 1 ? 'classificou' : 'classificaram'} o indicador como malicioso e ${s} como suspeito.${u ? ' ' + u + (u === 1 ? ' motor não emitiu' : ' motores não emitiram') + ' veredito.' : ''}`,
    fields: {
      'Última análise': date(data.last_analysis_date),
      Malicioso: m,
      Suspeito: s,
      Inofensivo: h,
      'Sem veredito': u,
      ...(timeout ? { 'Tempo esgotado': timeout } : {}),
      ...(other ? { 'Outros resultados': other } : {}),
    },
  };
}
export function abuse(data: {
  abuseConfidenceScore: number;
  totalReports: number;
  numDistinctUsers: number;
  lastReportedAt?: string | null;
  usageType?: string;
  isp?: string;
  domain?: string;
}): Report {
  const score = count(data.abuseConfidenceScore),
    reports = count(data.totalReports),
    users = count(data.numDistinctUsers);
  if (score > 100) throw Error();
  return {
    alert:
      reports > 0 || score > 0
        ? {
            tone: 'orange',
            label: 'Indícios de abuso',
            task: 'Comparar as datas das denúncias com os eventos do ambiente.',
          }
        : unknown,
    summary:
      `O AbuseIPDB atribuiu uma pontuação de ${score}% ao IP. ` +
      (reports
        ? `Nos últimos 90 dias, a fonte recebeu ${reports} ${reports === 1 ? 'denúncia' : 'denúncias'} de ${users} ${users === 1 ? 'usuário' : 'usuários distintos'}.`
        : 'Não houve denúncias nos últimos 90 dias.'),
    fields: {
      'Confiança de abuso': score + '%',
      'Denúncias em 90 dias': reports,
      'Usuários distintos': users,
      'Última denúncia': date(data.lastReportedAt),
      'Tipo de uso': data.usageType || '—',
      Provedor: data.isp || '—',
      Domínio: data.domain || '—',
    },
  };
}
export function grey(a: {
  classification?: string;
  noise: boolean;
  riot: boolean;
  last_seen?: string;
  name?: string;
}): Report {
  if (typeof a.noise !== 'boolean' || typeof a.riot !== 'boolean')
    throw Error();
  const classification =
    (
      {
        malicious: 'Malicioso',
        benign: 'Benigno',
        unknown: 'Desconhecido',
      } as Record<string, string>
    )[a.classification ?? ''] ??
    a.classification ??
    'Não informada';
  return {
    alert:
      a.classification === 'malicious'
        ? { tone: 'red', label: 'IP classificado como malicioso', task: review }
        : a.classification === 'benign'
          ? { tone: 'green', label: 'IP classificado como benigno' }
          : a.noise
            ? { tone: 'orange', label: 'Varredura observada', task: review }
            : unknown,
    summary: a.noise
      ? 'O GreyNoise observou atividade de varredura deste IP. Consulte a classificação separadamente.'
      : 'O GreyNoise não registrou varredura para este IP na resposta atual.',
    fields: {
      Classificação: classification,
      'Atividade de varredura': a.noise ? 'Sim' : 'Não',
      'Presente no RIOT': a.riot ? 'Sim' : 'Não',
      'Última observação': a.last_seen || '—',
      Identificação: a.name || '—',
    },
  };
}
export function otx(total: number): Report {
  count(total);
  return {
    alert: total ? { tone: 'blue', label: 'Menções em publicações' } : unknown,
    summary: total
      ? `O indicador aparece em ${total} ${total === 1 ? 'publicação do OTX (Pulse)' : 'publicações do OTX (Pulses)'}. A quantidade de menções não mede a gravidade.`
      : 'Nenhuma publicação relacionada foi encontrada no OTX. Isso não confirma que o indicador seja seguro.',
    fields: { 'Pulses relacionados': total },
  };
}
export function fox(
  records: {
    malware_printable?: string;
    confidence_level?: number;
    first_seen?: string;
  }[],
): Report {
  const families = [
    ...new Set(records.map((x) => x.malware_printable).filter(Boolean)),
  ];
  const levels = records.flatMap((x) =>
    x.confidence_level == null ? [] : [count(x.confidence_level)],
  );
  const latest = records
    .map((x) => x.first_seen ?? '')
    .sort()
    .at(-1);
  return {
    alert: records.length
      ? {
          tone: 'orange',
          label: 'Correspondência no ThreatFox',
          task: 'Verificar se a associação se aplica ao incidente em análise.',
        }
      : unknown,
    summary: records.length
      ? `O ThreatFox retornou ${records.length} ${records.length === 1 ? 'correspondência' : 'correspondências'}. A confiança se refere a cada registro individual.`
      : 'Nenhuma correspondência na consulta. Isso não confirma que o indicador seja seguro.',
    fields: {
      Correspondências: records.length,
      ...(families.length ? { 'Famílias citadas': families.join(', ') } : {}),
      ...(levels.length
        ? { 'Maior confiança registrada': Math.max(...levels) + '%' }
        : {}),
      ...(latest ? { 'Registro mais recente': latest } : {}),
    },
  };
}
export function haus(total: number): Report {
  count(total);
  return {
    alert: total
      ? {
          tone: 'orange',
          label: 'Associação com URLs de malware',
          task: 'Verificar se os registros internos contêm referências a este indicador.',
        }
      : unknown,
    summary: total
      ? `O URLhaus associou ${total} ${total === 1 ? 'URL' : 'URLs'} de distribuição de malware a este indicador. A associação não indica se o conteúdo ainda está ativo.`
      : 'O URLhaus não retornou URLs associadas. Isso não confirma que o indicador seja seguro.',
    fields: { 'URLs associadas': total },
  };
}
