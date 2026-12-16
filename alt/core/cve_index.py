"""Optional SQLite index for official CVEs and their last valid evidence."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from datetime import UTC, datetime
import json
import os
from pathlib import Path
import re
import sqlite3
import tarfile

from . import InputError, cve_sources as providers, cves
from .cve_enrichment import SEVERITIES, assemble, attempt, collect, number

SOURCES = ("nvd", "first_epss", "cisa_kev")
TTL = {"nvd": 86400, "first_epss": 86400, "cisa_kev": 21600}
RETRY_INTERVAL = 900
CATALOG_TTL = 86400
API = "https://api.github.com/repos/" + cves.REPO
RAW = "https://raw.githubusercontent.com/" + cves.REPO
SHA = re.compile(r"[0-9a-f]{40}", re.ASCII)
SCHEMA = """
CREATE TABLE checkpoint (
    id INTEGER PRIMARY KEY CHECK(id=1),
    revision TEXT NOT NULL,
    delta_at REAL NOT NULL,
    fetched_at REAL NOT NULL,
    last_error_at REAL
);
CREATE TABLE records (
    id TEXT PRIMARY KEY,
    path TEXT NOT NULL,
    published REAL,
    state TEXT NOT NULL,
    schema TEXT,
    assigner TEXT NOT NULL,
    search_text TEXT NOT NULL,
    original TEXT NOT NULL,
    retrieved_at REAL NOT NULL,
    cvss REAL,
    severity INTEGER
);
CREATE INDEX records_period ON records(state, published, id);
CREATE TABLE evidence (
    id TEXT NOT NULL REFERENCES records(id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    payload TEXT,
    fetched_at REAL,
    attempted_at REAL NOT NULL,
    expires_at REAL,
    next_attempt REAL NOT NULL,
    error TEXT,
    PRIMARY KEY(id, source)
);
CREATE INDEX evidence_refresh ON evidence(source, next_attempt);
PRAGMA user_version=1;
"""


def moment():
    return datetime.now(UTC).timestamp()


def timestamp(value):
    parsed = cves.publication(value)
    return parsed.timestamp() if parsed is not None else None


def iso(value):
    return datetime.fromtimestamp(value, UTC).isoformat() if value is not None else None


def encoded(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


@contextmanager
def open_index(path, *, write=False):
    target = Path(path).expanduser().resolve()
    if write and not target.exists():
        try:
            descriptor = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass
        except OSError:
            raise InputError("Não foi possível criar o índice CVE. Confira o diretório e a permissão.") from None
        else:
            os.close(descriptor)
    uri = target.as_uri() + ("?mode=rw" if write else "?mode=ro")
    try:
        with closing(sqlite3.connect(uri, uri=True, timeout=10)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA foreign_keys=ON")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if write:
                db.execute("PRAGMA journal_mode=WAL")
                if version == 0:
                    with db:
                        db.execute("BEGIN IMMEDIATE")
                        if db.execute("PRAGMA user_version").fetchone()[0] == 0:
                            for statement in SCHEMA.split(";"):
                                if statement.strip():
                                    db.execute(statement)
                version = db.execute("PRAGMA user_version").fetchone()[0]
            if version != 1:
                raise InputError("Índice CVE ausente ou com esquema incompatível. Execute alt cve-sync.")
            yield db
    except sqlite3.Error:
        raise InputError("Não foi possível acessar o índice CVE. Confira o caminho e as permissões.") from None


def get_checkpoint(db):
    return db.execute("SELECT * FROM checkpoint WHERE id=1").fetchone()


def get_json(url):
    return providers.fetch_json(url)


def official_snapshot():
    revision = get_json(API + "/commits/main")["sha"]
    if not isinstance(revision, str) or not SHA.fullmatch(revision):
        raise ValueError("Invalid revision")
    log = get_json(f"{RAW}/{revision}/cves/deltaLog.json")
    if not isinstance(log, list) or not log:
        raise ValueError("Empty delta history")
    dated = []
    for batch in log:
        date = timestamp(batch["fetchTime"])
        if date is None or not all(isinstance(batch[key], list) for key in ("new", "updated", "error")):
            raise ValueError("Invalid delta batch")
        dated.append((date, batch))
    return revision, dated


def official_records(revision, dated, previous, rebuild):
    if previous is None or rebuild:
        yield from cves.records(revision, None)
        return
    if previous["revision"] == revision:
        return
    baseline = previous["delta_at"]
    if not min(date for date, _ in dated) <= baseline <= max(date for date, _ in dated):
        raise InputError("O checkpoint saiu da janela oficial. Execute alt cve-sync --rebuild.")
    changes = set()
    for date, batch in dated:
        if date >= baseline:
            if batch["error"]:
                raise InputError("O log oficial contém falhas no intervalo. Verifique a fonte antes de reconstruir.")
            for change in batch["new"] + batch["updated"]:
                identifier = change["cveId"]
                if not cves.ID.fullmatch(identifier):
                    raise ValueError("Invalid CVE identifier")
                changes.add(identifier)
    for identifier in sorted(changes):
        yield from cves.records(revision, identifier)


def searchable(record):
    metadata = record["cveMetadata"]
    cna = record.get("containers", {}).get("cna", {})
    fields = [metadata["cveId"], metadata.get("assignerShortName"), cna.get("title")]
    fields.extend(item.get("value") for item in cna.get("descriptions", []))
    fields.extend(item.get(key) for item in cna.get("affected", []) for key in ("vendor", "product"))
    return "\x00".join(value.casefold() for value in fields if isinstance(value, str))


def base_metrics(original, nvd=None):
    names = ("cvss", "other_metrics", "cwe", "descriptions", "affected", "references", "solutions",
             "workarounds", "remediation_references", "configurations", "cpe_matches")
    result = {key: [] for key in names}
    collect(result, original, nvd, None)
    chosen = result["selected_cvss"] or {}
    severity = (chosen.get("severity") or "").upper()
    return chosen.get("score"), SEVERITIES.index(severity) if severity in SEVERITIES else None


def upsert(db, path, record, fetched):
    metadata = record["cveMetadata"]
    identifier = metadata["cveId"]
    if not cves.ID.fullmatch(identifier) or not cves.PATH.fullmatch("snapshot/" + path) or not path.endswith(f"/{identifier}.json"):
        raise ValueError("Invalid record path")
    original = encoded(record)
    exists = db.execute("SELECT original FROM records WHERE id=?", (identifier,)).fetchone()
    if exists and exists["original"] == original:
        return False
    prior = db.execute("SELECT payload FROM evidence WHERE id=? AND source='nvd'", (identifier,)).fetchone()
    raw_nvd = json.loads(prior["payload"]) if prior and prior["payload"] is not None else None
    score, level = base_metrics(record, raw_nvd)
    db.execute(
        """INSERT INTO records VALUES(?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(id) DO UPDATE SET path=excluded.path, published=excluded.published, state=excluded.state,
        schema=excluded.schema, assigner=excluded.assigner, search_text=excluded.search_text,
        original=excluded.original, retrieved_at=excluded.retrieved_at, cvss=excluded.cvss, severity=excluded.severity""",
        (identifier, path, timestamp(metadata.get("datePublished")), metadata["state"], record.get("dataVersion"),
         (metadata.get("assignerShortName") or "").casefold(), searchable(record), original, fetched, score, level),
    )
    if exists:
        db.execute("UPDATE evidence SET next_attempt=0, expires_at=0 WHERE id=? AND source='nvd'", (identifier,))
    return True


def sync(path, *, rebuild=False):
    """Commit records and checkpoint atomically. A failed update keeps the previous catalog."""
    started = moment()
    try:
        revision, dated = official_snapshot()
        fetched = moment()
        with open_index(path, write=True) as db, db:
            db.execute("BEGIN IMMEDIATE")
            previous = get_checkpoint(db)
            if previous and started < previous["fetched_at"]:
                raise InputError("Outro processo já gravou uma atualização mais recente.")
            if previous and max(date for date, _ in dated) < previous["delta_at"]:
                raise InputError("O catálogo recebido é anterior ao checkpoint local. Tente novamente.")
            if rebuild:
                db.execute("CREATE TEMP TABLE rebuilt_ids (id TEXT PRIMARY KEY)")
            changes = 0
            for source_path, record in official_records(revision, dated, previous, rebuild):
                changes += upsert(db, source_path, record, fetched)
                if rebuild:
                    db.execute("INSERT INTO rebuilt_ids VALUES (?)", (record["cveMetadata"]["cveId"],))
            if rebuild:
                db.execute("DELETE FROM records WHERE id NOT IN (SELECT id FROM rebuilt_ids)")
            count = db.execute("SELECT count(*) FROM records").fetchone()[0]
            if not count:
                raise ValueError("Empty index")
            delta_at = max(date for date, _ in dated)
            db.execute("INSERT OR REPLACE INTO checkpoint VALUES (1,?,?,?,NULL)", (revision, delta_at, fetched))
            return {"revision": revision, "synchronized_at": iso(fetched), "changed": changes, "records": count}
    except (InputError, OSError, ValueError, TypeError, KeyError, AttributeError, tarfile.TarError, providers.SourceFailure) as error:
        try:
            if Path(path).expanduser().is_file():
                with open_index(path, write=True) as db, db:
                    db.execute("UPDATE checkpoint SET last_error_at=? WHERE fetched_at<=?",
                               (moment(), started))
        except InputError:
            pass
        if isinstance(error, InputError):
            raise
        raise cves.SourceError("A sincronização oficial falhou. O último índice válido foi preservado.") from None


def due_records(db, source, limit, now, start=None, end=None):
    return [row[0] for row in db.execute(
        """SELECT r.id FROM records r LEFT JOIN evidence e ON e.id=r.id AND e.source=?
        WHERE r.state='PUBLISHED' AND coalesce(e.next_attempt,0)<=?
        AND (? IS NULL OR r.published>=?) AND (? IS NULL OR r.published<?)
        ORDER BY coalesce(e.next_attempt,0), r.published DESC, r.id LIMIT ?""",
        (source, now, start, start, end, end, limit),
    )]


def save_evidence(db, identifier, source, value, failure, now, api_data=None):
    fetched = None
    if failure is None:
        payload, fetched_iso = value
        fetched = timestamp(fetched_iso)
        if fetched is None:
            failure = {"status": "invalid"}
        elif source == "nvd" and payload is not None:
            try:
                score, level = base_metrics(api_data, payload)
            except (ValueError, KeyError, TypeError, AttributeError):
                failure = {"status": "invalid"}
    if failure is not None:
        db.execute(
            """INSERT INTO evidence(id,source,attempted_at,next_attempt,error) VALUES(?,?,?,?,?)
            ON CONFLICT(id,source) DO UPDATE SET attempted_at=excluded.attempted_at,
            next_attempt=excluded.next_attempt,error=excluded.error
            WHERE excluded.attempted_at>=evidence.attempted_at""",
            (identifier, source, now, now + RETRY_INTERVAL, failure["status"]),
        )
        return False

    db.execute(
        """INSERT INTO evidence VALUES(?,?,?,?,?,?,?,NULL)
        ON CONFLICT(id,source) DO UPDATE SET payload=excluded.payload, fetched_at=excluded.fetched_at,
        attempted_at=excluded.attempted_at, expires_at=excluded.expires_at,
        next_attempt=excluded.next_attempt,error=NULL
        WHERE evidence.fetched_at IS NULL OR excluded.fetched_at>=evidence.fetched_at""",
        (identifier, source, encoded(payload), fetched, now, fetched + TTL[source], fetched + TTL[source]),
    )
    if source == "nvd":
        persisted = db.execute("SELECT payload FROM evidence WHERE id=? AND source='nvd'", (identifier,)).fetchone()
        score, level = base_metrics(api_data, json.loads(persisted["payload"]))
        db.execute("UPDATE records SET cvss=?,severity=? WHERE id=?", (score, level, identifier))
    return True


def refresh(path, *, limit=5, nvd_key=None, start=None, end=None):
    """Refresh bounded batches without holding the database writer lock over HTTP."""
    if type(limit) is not int or not 1 <= limit <= 20:
        raise InputError("O lote deve ter entre 1 e 20 CVEs por fonte.")
    now = moment()
    start = start.timestamp() if start else None
    end = end.timestamp() if end else None
    with open_index(path, write=True) as db:
        if not get_checkpoint(db):
            raise InputError("Sincronize o catálogo antes de enriquecê-lo.")
        pending = {source: due_records(db, source, limit, now, start, end) for source in SOURCES}

        def batch(source, connector):
            ids = pending[source]
            if not ids:
                return {}
            value, failure = attempt(connector)
            if failure:
                return {identifier: (None, failure) for identifier in ids}
            payload, fetched = value
            if source == "cisa_kev":
                released, entries = payload
                return {identifier: (({"released": released, "entry": entries.get(identifier)}, fetched), None)
                        for identifier in ids}
            return {identifier: ((payload.get(identifier), fetched), None) for identifier in ids}

        with ThreadPoolExecutor(max_workers=3) as pool:
            nvd = pool.submit(lambda: {identifier: attempt(providers.nvd_lookup, identifier, nvd_key)
                                       for identifier in pending["nvd"]})
            epss = pool.submit(batch, "first_epss", lambda: providers.epss_batch(pending["first_epss"]))
            kev = pool.submit(batch, "cisa_kev", providers.kev_catalog)
            batches = dict(zip(SOURCES, (nvd.result(), epss.result(), kev.result()), strict=True))
        counts = {source: {"saved": 0, "failed": 0} for source in SOURCES}
        with db:
            db.execute("BEGIN IMMEDIATE")
            for source, results in batches.items():
                for identifier, (value, failure) in results.items():
                    record = db.execute("SELECT original,retrieved_at FROM records WHERE id=?", (identifier,)).fetchone()
                    if record is None or record["retrieved_at"] > now:
                        continue
                    if source == "first_epss" and value and value[0] is not None:
                        payload, _ = value
                        if not isinstance(payload, dict) or any(
                            providers_value is None for providers_value in (
                                number(payload.get("epss"), 1), number(payload.get("percentile"), 1)
                            )
                        ):
                            failure = {"status": "invalid"}
                    success = save_evidence(db, identifier, source, value, failure, now,
                                            json.loads(record["original"]))
                    counts[source]["saved" if success else "failed"] += 1
        return counts


JOINS = """
FROM records r
LEFT JOIN evidence n ON n.id=r.id AND n.source='nvd'
LEFT JOIN evidence e ON e.id=r.id AND e.source='first_epss'
LEFT JOIN evidence k ON k.id=r.id AND k.source='cisa_kev'
"""
FIELDS = {
    "date": "r.published",
    "cvss": "r.cvss",
    "severity": "r.severity",
    "epss": "CAST(json_extract(e.payload,'$.epss') AS REAL)",
    "kev": "CASE WHEN k.fetched_at IS NOT NULL THEN json_type(k.payload,'$.entry')='object' END",
}


def conditions(query):
    clauses = ["r.state='PUBLISHED'"]
    params = []
    for condition, value in (
        ("r.id=?", query.id),
        ("r.published>=?", query.start.timestamp() if query.start else None),
        ("r.published<?", query.end.timestamp() if query.end else None),
        ("r.schema=?", query.schema),
        ("instr(r.assigner,?)>0", query.assigner.casefold() if query.assigner else None),
        ("instr(r.search_text,?)>0", query.search.casefold() if query.search else None),
    ):
        if value is not None:
            clauses.append(condition)
            params.append(value)
    return clauses, params


def read_evidence(db, identifier):
    return {row["source"]: row for row in db.execute("SELECT * FROM evidence WHERE id=?", (identifier,))}


def display_row(db, row, query, revision, now):
    original = json.loads(row["original"])
    summary = cves.entry(original, query, revision, row["path"])
    if not query.enrichment:
        return summary
    stored = read_evidence(db, row["id"])

    def previous(source):
        value = stored.get(source)
        if value is None or value["fetched_at"] is None:
            failure = {"status": value["error"] if value else "pending"}
            return None, failure
        return (json.loads(value["payload"]), iso(value["fetched_at"])), None

    nvd = previous("nvd")
    epss, epss_failure = previous("first_epss")
    kev, kev_failure = previous("cisa_kev")
    epss_response = (({row["id"]: epss[0]} if epss[0] is not None else {}, epss[1]), None) if epss else (None, epss_failure)
    if kev:
        payload, fetched = kev
        entry = payload["entry"]
        kev_response = (((payload["released"], {row["id"]: entry} if entry else {}), fetched), None)
    else:
        kev_response = None, kev_failure
    result = assemble(
        {**summary, "original": original, "retrieved_at": iso(row["retrieved_at"])},
        nvd, epss_response, kev_response,
    )
    for name in SOURCES:
        source = result["enrichment"]["sources"][name]
        stored_source = stored.get(name)
        if stored_source:
            source["last_attempt_at"] = iso(stored_source["attempted_at"])
            source["last_attempt_error"] = stored_source["error"]
        source["stale"] = bool(stored_source and stored_source["fetched_at"] is not None
                               and (stored_source["expires_at"] <= now or stored_source["error"]))
    return result


def coverage(db, clauses, params, now):
    fields = []
    for alias in ("n", "e", "k"):
        fields += [
            f"sum({alias}.fetched_at IS NULL)",
            f"sum({alias}.fetched_at IS NOT NULL AND ({alias}.expires_at<=? OR {alias}.error IS NOT NULL))",
        ]
    row = db.execute(f"SELECT {', '.join(fields)}, count(*) {JOINS} WHERE {' AND '.join(clauses)}",
                     (now, now, now, *params)).fetchone()
    total = row[-1]
    return total, {
        source: {"unknown": row[i * 2] or 0, "stale": row[i * 2 + 1] or 0,
                 "current": total - (row[i * 2] or 0) - (row[i * 2 + 1] or 0)}
        for i, source in enumerate(SOURCES)
    }


def query_index(path, query):
    """Rank the full matching cohort in SQLite, then apply limit and offset."""
    now = moment()
    with open_index(path) as db, db:
        db.execute("BEGIN")
        checkpoint = get_checkpoint(db)
        if not checkpoint:
            raise InputError("O índice CVE ainda está vazio. Execute alt cve-sync.")
        clauses, params = conditions(query)
        total, sources = coverage(db, clauses, params, now)
        for field, operator, value in (
            ("cvss", ">=", query.min_cvss),
            ("epss", ">=", query.min_epss),
            ("kev", "=", query.kev),
            ("severity", "=", SEVERITIES.index(query.severity) if query.severity else None),
        ):
            if value is not None:
                clauses.append(f"({FIELDS[field]}){operator}?")
                params.append(value)
        if query.kev is False:
            clauses.append("k.expires_at>? AND k.error IS NULL")
            params.append(now)
        where = " WHERE " + " AND ".join(clauses)
        matched = db.execute("SELECT count(*) " + JOINS + where, params).fetchone()[0]
        key = FIELDS[query.sort]
        direction = "ASC" if query.order == "asc" else "DESC"
        records = db.execute(
            f"SELECT r.* {JOINS}{where} ORDER BY ({key}) IS NULL, {key} {direction}, r.id LIMIT ? OFFSET ?",
            (*params, query.limit, query.offset),
        )
        results = [display_row(db, row, query, checkpoint["revision"], now) for row in records]
        catalog_stale = (checkpoint["last_error_at"] is not None
                         or now - checkpoint["fetched_at"] > CATALOG_TTL)
        partial = any(value["unknown"] for value in sources.values())
        stale = catalog_stale or any(value["stale"] for value in sources.values())
        return {"ref": checkpoint["revision"], "total": total, "filtered_total": matched, "results": results,
                "index": {"status": "stale" if stale else "partial" if partial else "complete",
                          "stale": stale, "partial": partial, "catalog_stale": catalog_stale,
                          "synchronized_at": iso(checkpoint["fetched_at"]),
                          "last_sync_failure_at": iso(checkpoint["last_error_at"]), "sources": sources,
                          "offset": query.offset, "limit": query.limit}}
