"""Combine vulnerability evidence without assigning a composite risk score."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
import math
import re

from . import cve_sources as sources

SEVERITIES = ("NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL")
SORTS = ("date", "cvss", "epss", "kev", "severity")


def number(value, maximum):
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        return None
    try:
        parsed = float(value)
    except ValueError:
        return None
    return parsed if math.isfinite(parsed) and 0 <= parsed <= maximum else None


def severity(score, version):
    if score is None:
        return None
    if version == "2.0":
        return "LOW" if score < 4 else "MEDIUM" if score < 7 else "HIGH"
    if version not in {"3.0", "3.1", "4.0"}:
        return None
    return ("NONE" if score == 0 else "LOW" if score < 4 else
            "MEDIUM" if score < 7 else "HIGH" if score < 9 else "CRITICAL")


def cvss(metric, rating, origin):
    version = metric.get("version")
    score = number(metric.get("baseScore"), 10)
    return {**origin, "version": version, "vector": metric.get("vectorString"),
            "score": score, "severity": rating or metric.get("baseSeverity") or severity(score, version),
            "details": metric}


def weaknesses(descriptions, origin):
    result = []
    for entry in descriptions:
        identifier = entry.get("cweId") or entry.get("value")
        match = re.fullmatch(r"CWE-(\d+)", identifier or "")
        if match:
            result.append({**origin, "id": identifier, "details": entry,
                           "url": f"https://cwe.mitre.org/data/definitions/{match[1]}.html"})
    return result


def cvss_rank(metric):
    # Compare equivalent base score versions first, then primary CNA evidence.
    version = {"4.0": 4, "3.1": 3, "3.0": 2, "2.0": 1}.get(metric["version"], 0)
    role = {"cna": 3, "Primary": 2, "adp": 1}.get(metric.get("role"), 0)
    return version, role, metric["score"]


def collect(result, original, nvd, kev):
    metrics = result["cvss"]
    containers = original.get("containers") or {}
    metadata = original["cveMetadata"]
    for role, entries in (("cna", [containers.get("cna") or {}]), ("adp", containers.get("adp", []))):
        for container in entries:
            provider = container.get("providerMetadata", {})
            origin = {"source": "CVEProject", "role": role, "provider": provider.get("shortName") or provider.get("orgId"),
                      "updated_at": provider.get("dateUpdated") or (metadata.get("dateUpdated") if role == "cna" else None)}
            for field in ("descriptions", "affected", "references", "solutions", "workarounds"):
                result[field].extend({**origin, "details": item} for item in container.get(field, []))
            for item in container.get("problemTypes", []):
                result["cwe"].extend(weaknesses(item.get("descriptions", []), origin))
            for group in container.get("metrics", []):
                for key, metric in group.items():
                    if key.lower().startswith("cvss") and isinstance(metric, dict):
                        metrics.append(cvss(metric, None, {**origin, "scenarios": group.get("scenarios", [])}))
                    elif key not in {"format", "scenarios"}:
                        result["other_metrics"].append({**origin, "type": key, "details": metric,
                                                        "scenarios": group.get("scenarios", [])})
            for item in container.get("references", []):
                tags = set(item.get("tags", []))
                if tags & {"patch", "vendor-advisory", "mitigation"}:
                    result["remediation_references"].append({**origin, "details": item})
    if nvd is not None:
        origin = {"source": "NVD", "updated_at": nvd.get("lastModified")}
        result["configurations"] = [{**origin, "details": item} for item in nvd.get("configurations", [])]
        for index, configuration in enumerate(nvd.get("configurations", [])):
            for node_index, node in enumerate(configuration.get("nodes", [])):
                for item in node.get("cpeMatch", []):
                    result["cpe_matches"].append({**origin, "configuration": index, "node": node_index,
                                                  "details": item})
        result["descriptions"].extend({**origin, "details": item} for item in nvd.get("descriptions", []))
        for item in nvd.get("references", []):
            result["references"].append({**origin, "details": item})
            if {tag.lower() for tag in item.get("tags", [])} & {"patch", "vendor advisory", "mitigation"}:
                result["remediation_references"].append({**origin, "details": item})
        for item in nvd.get("weaknesses", []):
            result["cwe"].extend(weaknesses(item.get("description", []), {**origin, "provider": item.get("source")}))
        for key, entries in nvd.get("metrics", {}).items():
            if key.lower().startswith("cvss"):
                for item in entries:
                    metrics.append(cvss(item["cvssData"], item.get("baseSeverity"),
                                        {**origin, "provider": item.get("source"), "role": item.get("type"),
                                         "assessment": item}))
    if kev:
        origin = {"source": "CISA KEV", "updated_at": result["sources"]["cisa_kev"]["updated_at"]}
        if kev.get("requiredAction"):
            result["solutions"].append({**origin, "details": {"value": kev["requiredAction"]}})
        result["cwe"].extend(weaknesses([{"cweId": item} for item in kev.get("cwes", [])], origin))
    eligible = [metric for metric in metrics if metric["score"] is not None]
    result["selected_cvss"] = max(eligible, key=cvss_rank, default=None)


def attempt(callback, *args):
    try:
        return callback(*args), None
    except sources.SourceFailure as error:
        return None, {"status": error.args[0], "error": error.args[1]}
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return None, {"status": "unavailable", "error": "Resposta indisponível ou inválida."}


def provenance(url, status, fetched=None, updated=None, failure=None):
    return {"url": url, "status": status, "fetched_at": fetched, "updated_at": updated, **(failure or {})}


def assemble(row, nvd_response, epss_response, kev_response):
    identifier = row["id"]
    original = row["original"]
    nvd_value, nvd_error = nvd_response
    epss_value, epss_error = epss_response
    kev_value, kev_error = kev_response
    nvd, nvd_fetched = nvd_value or (None, None)
    epss_entries, epss_fetched = epss_value or ({}, None)
    (kev_date, kev_entries), kev_fetched = kev_value or ((None, {}), None)
    epss = epss_entries.get(identifier)
    kev = kev_entries.get(identifier)
    probability = number(epss.get("epss"), 1) if epss else None
    percentile = number(epss.get("percentile"), 1) if epss else None
    epss_score = {"probability": probability, "percentile": percentile, "date": epss.get("date")} if epss else None
    if epss and (probability is None or percentile is None):
        epss_error = {"status": "invalid", "error": "Pontuação EPSS inválida ou incompleta."}
    result = {name: [] for name in ("cvss", "other_metrics", "cwe", "descriptions", "affected", "references", "solutions",
                                     "workarounds", "remediation_references", "configurations", "cpe_matches")}
    result.update(
        epss=epss_score, kev={"listed": bool(kev) if kev_value is not None else None, "entry": kev},
        sources={
            "cve_project": provenance(row["url"], "available", row["retrieved_at"],
                                      original["cveMetadata"].get("dateUpdated")),
            "nvd": provenance(f"{sources.NVD}?cveIds={identifier}", "available" if nvd else "not_found",
                              nvd_fetched, nvd.get("lastModified") if nvd else None, nvd_error),
            "first_epss": provenance(f"{sources.EPSS}?cve={identifier}", "available" if epss else "not_found",
                                     epss_fetched, epss.get("date") if epss else None, epss_error),
            "cisa_kev": provenance(sources.KEV, "available" if kev else "not_listed", kev_fetched,
                                   kev_date, kev_error),
        },
    )
    try:
        collect(result, original, nvd, kev)
    except (ValueError, TypeError, KeyError, AttributeError):
        if nvd is None:
            raise
        # Discard partially decoded provider evidence but keep the official record.
        result = {**result, **{key: [] for key in ("cvss", "other_metrics", "cwe", "descriptions", "affected",
                  "references", "solutions", "workarounds", "remediation_references", "configurations", "cpe_matches")}}
        result["sources"]["nvd"].update(status="invalid", error="Resposta NVD incompleta ou inválida.")
        collect(result, original, None, kev)
    return {**row, "enrichment": result}


def enrich(rows, api_key=None):
    if not rows:
        return []
    identifiers = [row["id"] for row in rows]
    with ThreadPoolExecutor(max_workers=3) as pool:
        epss = pool.submit(attempt, sources.epss_batch, identifiers)
        kev = pool.submit(attempt, sources.kev_catalog)
        nvd = pool.submit(lambda: [attempt(sources.nvd_lookup, identifier, api_key) for identifier in identifiers])
        return [assemble(row, evidence, epss.result(), kev.result())
                for row, evidence in zip(rows, nvd.result(), strict=True)]


def metric(row, name):
    data = row["enrichment"]
    selected = data["selected_cvss"] or {}
    if name == "cvss":
        return selected.get("score")
    if name == "severity":
        rating = (selected.get("severity") or "").upper()
        return SEVERITIES.index(rating) if rating in SEVERITIES else None
    if name == "epss":
        return (data["epss"] or {}).get("probability")
    if name == "kev":
        return data["kev"]["listed"]
    try:
        when = datetime.fromisoformat(row["published"])
        return (when if when.tzinfo else when.replace(tzinfo=UTC)).timestamp()
    except (ValueError, TypeError):
        pass
    return None


def prioritize(rows, query):
    def accepts(row):
        score, probability, kev = (metric(row, key) for key in ("cvss", "epss", "kev"))
        selected = row["enrichment"]["selected_cvss"] or {}
        return (
            (query.min_cvss is None or score is not None and score >= query.min_cvss)
            and (query.min_epss is None or probability is not None and probability >= query.min_epss)
            and (query.kev is None or kev is query.kev)
            and (query.severity is None or (selected.get("severity") or "").upper() == query.severity)
        )

    eligible = [row for row in rows if accepts(row)]
    known, unknown = [], []
    for row in eligible:
        value = metric(row, query.sort)
        (known if value is not None else unknown).append((value, row))
    known.sort(key=lambda pair: pair[0], reverse=query.order == "desc")
    return [row for _, row in known + unknown]
