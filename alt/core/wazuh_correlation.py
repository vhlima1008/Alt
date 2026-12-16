"""Correlate Wazuh observations with explicit CVE applicability evidence."""

from collections import defaultdict
from datetime import UTC, datetime
import json
import os
from urllib.parse import urlsplit

from . import InputError, cve_index, cves, wazuh


def normalized(value):
    if not isinstance(value, str):
        return ""
    return " ".join(value.casefold().split())


def identity(software):
    return tuple(normalized(software.get(key)) for key in ("vendor", "name", "version"))


def correlate(software, affected):
    """Compare literal versions. Distro backports and complex rules need review."""
    product = affected.get("product") or affected.get("packageName")
    if not normalized(product) or normalized(software.get("name")) != normalized(product):
        return None
    vendor = normalized(software.get("vendor"))
    expected = normalized(affected.get("vendor"))
    if vendor and expected and vendor != expected:
        return None
    version = software.get("version")
    if not isinstance(version, str) or not version.strip():
        return "INSUFFICIENT_DATA", "Versão instalada indisponível."
    versions = affected.get("versions") or []
    exact = [rule for rule in versions if rule.get("version") == version
             and not {"lessThan", "lessThanOrEqual", "changes"} & rule.keys()
             and not any(symbol in version for symbol in ("*", "?"))]
    scoped = any(affected.get(key) for key in
                 ("platforms", "modules", "programFiles", "programRoutines", "repo"))
    packaging = normalized(software.get("type"))
    # Only explicitly upstream packages are allowed to yield a positive Alt finding.
    registry = affected.get("collectionURL")
    try:
        origin = urlsplit(registry) if isinstance(registry, str) else None
        upstream = origin is not None and origin.scheme == "https" and origin.hostname in {
            "pypi": {"pypi.org"}, "npm": {"npmjs.com", "www.npmjs.com", "registry.npmjs.org"},
            "maven": {"repo.maven.apache.org", "repo1.maven.org", "central.sonatype.com"},
            "nuget": {"nuget.org", "www.nuget.org", "api.nuget.org"},
        }.get(packaging, set())
    except ValueError:
        upstream = False
    straightforward = (
        len(exact) == 1 and len(versions) == 1 and not scoped and upstream
        and bool(vendor and expected and vendor == expected)
    )
    if straightforward and exact[0].get("status") == "affected":
        return "ALT_DETECTED", "Fabricante, produto, ecossistema e versão literal afetada coincidem."
    if straightforward and exact[0].get("status") == "unaffected":
        return "NOT_AFFECTED", "A versão literal consta como não afetada no registro."
    return "POTENTIALLY_AFFECTED", "Produto correspondente. Revise versão, plataforma e correções do fornecedor."


def candidates(db, names):
    """Read matching CNA entries in one SQLite pass; no external inventory transfer."""
    if not names:
        return
    sql = """
        SELECT r.id, r.original, r.cvss, r.severity, r.published, r.path, r.retrieved_at
        FROM records r
        WHERE r.state='PUBLISHED' AND EXISTS (
            SELECT 1 FROM json_each(json_extract(r.original,'$.containers.cna.affected')) a
            WHERE alt_normalize(json_extract(a.value,'$.product')) IN (SELECT value FROM json_each(?))
               OR alt_normalize(json_extract(a.value,'$.packageName')) IN (SELECT value FROM json_each(?))
        )
        ORDER BY r.cvss IS NULL, r.cvss DESC, r.id
    """
    db.create_function("alt_normalize", 1, normalized, deterministic=True)
    names_json = json.dumps(sorted(names))
    yield from db.execute(sql, (names_json, names_json))


def enrich_from_index(db, result, index_rows, revision):
    now = cve_index.moment()
    query = cves.Query(enrichment=True)
    for finding in result:
        identifier = finding["id"]
        row = index_rows.get(identifier)
        if row is None:
            row = db.execute("SELECT * FROM records WHERE id=? AND state='PUBLISHED'", (identifier,)).fetchone()
        if not row:
            continue
        entry = cve_index.display_row(db, row, query, revision, now)
        evidence = entry["enrichment"]
        finding["cve"] = {"title": entry["title"], "url": entry["url"],
                          "cvss": evidence["selected_cvss"], "epss": evidence["epss"],
                          "kev": evidence["kev"], "sources": evidence["sources"]}


def scan(identifier, *, env=None, limit=100):
    env = os.environ if env is None else env
    if type(limit) is not int or not 1 <= limit <= 1000:
        raise InputError("O limite deve estar entre 1 e 1000.")
    inventory = wazuh.snapshot(identifier, env, detections=True)
    findings = {}
    priorities = {"WAZUH_DETECTED": 0, "ALT_DETECTED": 1, "POTENTIALLY_AFFECTED": 2,
                  "INSUFFICIENT_DATA": 3, "NOT_AFFECTED": 4}
    for detection in inventory["vulnerabilities"]:
        software = detection["package"]
        key = (detection["id"], identity(software))
        findings.setdefault(key, {"id": detection["id"], "package": software,
            "status": "WAZUH_DETECTED", "evidence": [{"source": "wazuh", "severity": detection["severity"]}]})
    by_name = defaultdict(list)
    for software in inventory["packages"]:
        name = normalized(software.get("name"))
        if name:
            by_name[name].append(software)
    index = {"status": "not_configured"}
    packages_without_identity = sum(not normalized(item.get("name")) or not item.get("version")
                                    for item in inventory["packages"])
    path = env.get("ALT_CVE_INDEX")
    if path:
        try:
            with cve_index.open_index(path) as db, db:
                db.execute("BEGIN")
                checkpoint = cve_index.get_checkpoint(db)
                if checkpoint is None:
                    raise InputError("O índice CVE ainda não foi sincronizado.")
                stale = checkpoint["last_error_at"] is not None or (
                    cve_index.moment() - checkpoint["fetched_at"] > cve_index.CATALOG_TTL
                )
                index = {"status": "stale" if stale else "available", "revision": checkpoint["revision"],
                         "synchronized_at": cve_index.iso(checkpoint["fetched_at"])}
                matched = {}
                for row in candidates(db, by_name):
                    original = json.loads(row["original"])
                    for affected in original.get("containers", {}).get("cna", {}).get("affected", []):
                        product = normalized(affected.get("product") or affected.get("packageName"))
                        for software in by_name[product]:
                            match = correlate(software, affected)
                            if not match:
                                continue
                            status, reason = match
                            if stale and status in ("ALT_DETECTED", "NOT_AFFECTED"):
                                status, reason = "POTENTIALLY_AFFECTED", "O índice CVE está desatualizado."
                            key = (row["id"], identity(software))
                            evidence = {"source": "cveproject", "reason": reason, "affected": affected}
                            previous = findings.get(key)
                            if previous:
                                previous["evidence"].append(evidence)
                                if previous["status"] != "WAZUH_DETECTED" and previous["status"] != status:
                                    previous["status"] = "POTENTIALLY_AFFECTED"
                            else:
                                findings[key] = {"id": row["id"], "package": software, "status": status,
                                                 "evidence": [evidence]}
                            matched[row["id"]] = row
                ranks = {}
                for identifier_value in {item["id"] for item in findings.values()}:
                    row = matched.get(identifier_value)
                    if row is None:
                        row = db.execute("SELECT cvss FROM records WHERE id=?", (identifier_value,)).fetchone()
                    ranks[identifier_value] = row["cvss"] if row and row["cvss"] is not None else -1
                results = sorted(findings.values(), key=lambda item: (
                    priorities[item["status"]], -ranks[item["id"]], item["id"], identity(item["package"])
                ))[:limit]
                enrich_from_index(db, results, matched, checkpoint["revision"])
        except InputError as error:
            index = {"status": "unavailable", "error": str(error)}
    if index["status"] in {"not_configured", "unavailable"}:
        results = sorted(findings.values(), key=lambda item: (item["id"], identity(item["package"])))[:limit]
    return {"agent": inventory["agent"], "manager_version": inventory.get("manager_version"),
            "sources": inventory["sources"], "index": index,
            "status": "complete" if inventory["status"] == "complete" and index["status"] == "available"
            and not packages_without_identity else "partial",
            "packages_without_identity": packages_without_identity,
            "evaluated_at": datetime.now(UTC).isoformat(), "total": len(findings), "results": results}
