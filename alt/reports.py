"""Normaliza a resposta de cada fornecedor para o contrato de relatório do Alt."""

from datetime import UTC, datetime

REVIEW = "Conferir os registros internos e documentar a conclusão da triagem."
UNKNOWN = ("grey", "Sem evidência conclusiva")


def report(alert, summary, fields):
    tone, label, *task = alert
    marker = {"tone": tone, "label": label}
    if task:
        marker["task"] = task[0]
    return {"alert": marker, "summary": summary, "fields": fields}


def count(value):
    if type(value) is not int or not 0 <= value <= 2**53 - 1:
        raise ValueError("Contagem inválida.")
    return value


def date(value):
    if value is None:
        return "Não informada"
    try:
        parsed = (
            datetime.fromisoformat(value) if isinstance(value, str)
            else datetime.fromtimestamp(value, UTC)
        )
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed.astimezone(UTC).strftime("%d/%m/%Y, %H:%M UTC")
    except (ValueError, TypeError, OverflowError, OSError):
        return "Não informada"


def virus_total(data):
    stats = data["last_analysis_stats"]
    malicious, suspicious, harmless, undetected = (
        count(stats[key]) for key in ("malicious", "suspicious", "harmless", "undetected")
    )
    total = sum(map(count, stats.values()))
    timeout = stats.get("timeout", 0)
    other = total - malicious - suspicious - harmless - undetected - timeout
    alert = UNKNOWN
    if malicious:
        alert = ("red", "Classificação maliciosa em pelo menos um motor", REVIEW)
    elif suspicious:
        alert = ("orange", "Resultado suspeito", REVIEW)
    elif harmless and harmless == total:
        alert = ("green", "Todos os motores indicaram resultado inofensivo")
    summary = (
        f"Entre {total} motores, {malicious} classificaram o indicador como malicioso "
        f"e {suspicious} como suspeito."
        if total else "A última análise não trouxe resultados de motores."
    )
    if undetected:
        summary += f" Sem veredito: {undetected}."
    fields = {"Última análise": date(data.get("last_analysis_date")), "Malicioso": malicious,
              "Suspeito": suspicious, "Inofensivo": harmless, "Sem veredito": undetected}
    if timeout:
        fields["Tempo esgotado"] = timeout
    if other:
        fields["Outros resultados"] = other
    return report(alert, summary, fields)


def abuse(data):
    score, reports, users = (
        count(data[key]) for key in ("abuseConfidenceScore", "totalReports", "numDistinctUsers")
    )
    if score > 100:
        raise ValueError("Pontuação inválida.")
    alert = ("orange", "Indícios de abuso", "Comparar as datas das denúncias com os eventos do ambiente.")
    summary = f"O AbuseIPDB atribuiu uma pontuação de {score}% ao IP. "
    summary += (
        f"Nos últimos 90 dias, a fonte recebeu {reports} denúncias de {users} usuários distintos."
        if reports else "Não houve denúncias nos últimos 90 dias."
    )
    return report(alert if reports or score else UNKNOWN, summary, {
        "Confiança de abuso": f"{score}%", "Denúncias em 90 dias": reports,
        "Usuários distintos": users, "Última denúncia": date(data.get("lastReportedAt")),
        "Tipo de uso": data.get("usageType") or "—", "Provedor": data.get("isp") or "—",
        "Domínio": data.get("domain") or "—",
    })


def grey(data):
    noise, riot = data["noise"], data["riot"]
    if type(noise) is not bool or type(riot) is not bool:
        raise ValueError("Classificação GreyNoise inválida.")
    classification = data.get("classification") or "Não informada"
    labels = {"malicious": "Malicioso", "benign": "Benigno", "unknown": "Desconhecido"}
    alert = {"malicious": ("red", "IP classificado como malicioso", REVIEW),
             "benign": ("green", "IP classificado como benigno")}.get(classification)
    if alert is None:
        alert = ("orange", "Varredura observada", REVIEW) if noise else UNKNOWN
    summary = ("O GreyNoise observou atividade de varredura deste IP." if noise else
               "O GreyNoise não registrou varredura para este IP na resposta atual.")
    return report(alert, summary, {
        "Classificação": labels.get(classification, classification),
        "Atividade de varredura": "Sim" if noise else "Não",
        "Presente no RIOT": "Sim" if riot else "Não",
        "Última observação": data.get("last_seen") or "—",
        "Identificação": data.get("name") or "—",
    })


def otx(total):
    count(total)
    summary = (f"O indicador aparece em {total} publicações do OTX (Pulses). "
               "A quantidade de menções não mede a gravidade." if total else
               "Nenhuma publicação relacionada foi encontrada no OTX.")
    return report(("blue", "Menções em publicações") if total else UNKNOWN,
                  summary, {"Pulses relacionados": total})


def fox(records):
    fields = {"Correspondências": len(records)}
    families = dict.fromkeys(item["malware_printable"] for item in records if item.get("malware_printable"))
    levels = [count(item["confidence_level"]) for item in records if item.get("confidence_level") is not None]
    latest = max((item.get("first_seen") or "" for item in records), default="")
    if families:
        fields["Famílias citadas"] = ", ".join(families)
    if levels:
        fields["Maior confiança registrada"] = f"{max(levels)}%"
    if latest:
        fields["Registro mais recente"] = latest
    alert = ("orange", "Correspondência no ThreatFox",
             "Verificar se a associação se aplica ao incidente em análise.")
    summary = (f"O ThreatFox retornou {len(records)} correspondências. A confiança é individual."
               if records else "Nenhuma correspondência na consulta.")
    return report(alert if records else UNKNOWN, summary, fields)


def haus(total):
    count(total)
    alert = ("orange", "Associação com URLs de malware",
             "Verificar se os registros internos contêm referências a este indicador.")
    summary = (f"O URLhaus associou {total} URLs ao indicador. A associação não indica atividade atual."
               if total else "O URLhaus não retornou URLs associadas.")
    return report(alert if total else UNKNOWN, summary, {"URLs associadas": total})
