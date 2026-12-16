"""Stream CVE records directly from the official CVE Program repository."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
import heapq
import json
import re
import tarfile
import sys
from urllib.error import HTTPError, URLError
from urllib.request import urlopen

from . import InputError
from .cve_enrichment import SEVERITIES, SORTS, enrich, number, prioritize

REPO = "CVEProject/cvelistV5"
ID = re.compile(r"CVE-(\d{4})-(\d{4,})", re.ASCII)
TAG = re.compile(r"cve_\d{4}-\d{2}-\d{2}_\d{4}Z", re.ASCII)
SCHEMA = re.compile(r"5\.\d+\.\d+", re.ASCII)
PATH = re.compile(r"[^/]+/(cves/\d{4}/\d+xxx/CVE-\d{4}-\d+\.json)", re.ASCII)


class SourceError(Exception):
    """The official source could not complete the request."""


@dataclass(frozen=True)
class Query:
    id: str | None = None
    release: str | None = None
    schema: str | None = None
    assigner: str | None = None
    search: str | None = None
    start: datetime | None = None
    end: datetime | None = None
    limit: int = 20
    enrichment: bool = False
    candidate_limit: int = 5
    min_cvss: float | None = None
    min_epss: float | None = None
    kev: bool | None = None
    severity: str | None = None
    sort: str = "date"
    order: str = "desc"
    offset: int = 0
    live: bool = False


def make_query(data, now=None):
    """Translate shared CLI/HTTP options into validated query inputs."""
    if not isinstance(data, dict):
        raise InputError("Informe um objeto de consulta CVE.")
    valid = {"id", "release", "schema", "assigner", "search", "since", "from", "to",
             "limit", "enrich", "candidate_limit", "min_cvss", "min_epss", "kev",
             "severity", "sort", "order", "offset", "live"}
    if data.keys() - valid:
        raise InputError("A consulta CVE contém opções desconhecidas.")
    fields = dict(data)
    for key in ("id", "release", "schema", "assigner", "search", "since", "from", "to",
                "severity", "sort", "order"):
        if key in fields and (not isinstance(fields[key], str) or not fields[key].strip() or len(fields[key]) > 253):
            raise InputError("Opção inválida: " + key)
    if "id" in fields:
        fields["id"] = fields["id"].upper()

    def boundary(key):
        value = fields.pop(key, None)
        if value is None:
            return None
        try:
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
                raise ValueError
            return datetime.fromisoformat(value).replace(tzinfo=UTC)
        except ValueError:
            raise InputError("Use datas válidas no formato YYYY-MM-DD.") from None

    start, end = boundary("from"), boundary("to")
    since = fields.pop("since", None)
    try:
        if end is not None:
            end += timedelta(days=1)
        if since is not None:
            match = re.fullmatch(r"([1-9]\d{0,8})([hdw])", since)
            if not match or start is not None or end is not None:
                raise InputError("Período inválido ou conflitante.")
            now = now if now is not None else datetime.now(UTC)
            amount, unit = match.groups()
            start = now - timedelta(seconds=int(amount) * {"h": 3600, "d": 86400, "w": 604800}[unit])
            end = now + timedelta(microseconds=1)
    except OverflowError:
        raise InputError("Período fora do intervalo suportado.") from None

    for key, maximum in (("min_cvss", 10), ("min_epss", 1)):
        if key in fields:
            parsed = number(fields[key], maximum)
            if parsed is None:
                raise InputError(f"{key} deve estar entre 0 e {maximum}.")
            fields[key] = parsed
    for key in ("enrich", "kev", "live"):
        if key in fields and type(fields[key]) is not bool:
            raise InputError("Opção booleana inválida: " + key)
    if "severity" in fields:
        fields["severity"] = fields["severity"].upper()
    requested = fields.pop("enrich", False)
    implied = fields.keys() & {"min_cvss", "min_epss", "kev", "severity", "candidate_limit"}
    enrichment = requested or bool(implied) or fields.get("sort", "date") != "date"
    return Query(start=start, end=end, enrichment=enrichment, **fields)


def publication(value):
    try:
        date = datetime.fromisoformat(value)
        return date.replace(tzinfo=UTC) if date.tzinfo is None else date
    except (TypeError, ValueError):
        return None


def entry(record, query, ref, path):
    metadata = record["cveMetadata"]
    if metadata["state"] != "PUBLISHED":
        return None
    schema = record.get("dataVersion")
    assigner = metadata.get("assignerShortName")
    published = metadata.get("datePublished")
    published_at = publication(published)
    if query.schema and schema != query.schema:
        return None
    if query.assigner and query.assigner.casefold() not in (assigner or "").casefold():
        return None
    if query.start is not None and (published_at is None or published_at < query.start):
        return None
    if query.end is not None and (published_at is None or published_at >= query.end):
        return None
    cna = record.get("containers", {}).get("cna", {})
    title = cna.get("title")
    if query.search:
        fields = [metadata["cveId"], assigner, title]
        fields.extend(d.get("value") for d in cna.get("descriptions", []))
        fields.extend(a.get(key) for a in cna.get("affected", []) for key in ("vendor", "product"))
        if not any(query.search.casefold() in value.casefold() for value in fields if isinstance(value, str)):
            return None
    return {"id": metadata["cveId"], "assigner": assigner, "published": published,
            "schema": schema, "title": title, "url": f"https://github.com/{REPO}/blob/{ref}/{path}"}


def records(ref, identifier):
    if identifier:
        year, number = ID.fullmatch(identifier).groups()
        path = f"cves/{year}/{number[:-3].lstrip('0') or '0'}xxx/{identifier}.json"
        with urlopen(f"https://raw.githubusercontent.com/{REPO}/{ref}/{path}", timeout=20) as response:
            yield path, json.load(response)
        return
    url = f"https://codeload.github.com/{REPO}/tar.gz/{ref}"
    options = {"stream": True} if sys.version_info >= (3, 13) else {}
    with urlopen(url, timeout=90) as response, tarfile.open(fileobj=response, mode="r|gz", **options) as archive:
        for member in archive:
            match = PATH.fullmatch(member.name)
            if match and member.isfile():
                with archive.extractfile(member) as source:
                    yield match[1], json.load(source)


def search(query, nvd_key=None, index_path=None):
    if query.id and not ID.fullmatch(query.id):
        raise InputError("ID de CVE inválido.")
    if query.release and query.release != "latest" and not TAG.fullmatch(query.release):
        raise InputError("Informe uma tag de release do cvelistV5.")
    if query.schema and not SCHEMA.fullmatch(query.schema):
        raise InputError("Versão de esquema inválida.")
    if type(query.limit) is not int or not 1 <= query.limit <= 1000:
        raise InputError("O limite deve estar entre 1 e 1000.")
    if query.start is not None and query.end is not None and query.start >= query.end:
        raise InputError("Período inválido ou conflitante.")
    if type(query.candidate_limit) is not int or not 1 <= query.candidate_limit <= 20:
        raise InputError("O limite de candidatos deve estar entre 1 e 20.")
    if query.sort not in SORTS or query.order not in ("asc", "desc"):
        raise InputError("Ordenação inválida.")
    if query.severity is not None and query.severity not in SEVERITIES:
        raise InputError("Severidade inválida.")
    if type(query.offset) is not int or query.offset < 0 or query.offset > 2**63 - 1:
        raise InputError("O deslocamento deve ser um inteiro não negativo.")
    if index_path and not query.release and not query.live:
        from .cve_index import query_index

        return query_index(index_path, query)
    if query.offset:
        raise InputError("A paginação por deslocamento exige o índice CVE.")
    try:
        release = query.release
        if release == "latest":
            with urlopen(f"https://api.github.com/repos/{REPO}/releases/latest", timeout=20) as response:
                release = json.load(response)["tag_name"]
            if not isinstance(release, str) or not TAG.fullmatch(release):
                raise SourceError("O GitHub retornou uma tag de release inesperada.")
        ref = f"refs/tags/{release}" if release else "refs/heads/main"
        total = 0
        retrieved_at = datetime.now(UTC).isoformat()

        def matches():
            nonlocal total
            for path, record in records(ref, query.id):
                matched = entry(record, query, ref, path)
                if matched is not None:
                    total += 1
                    if query.enrichment:
                        matched["original"] = record
                        matched["retrieved_at"] = retrieved_at
                    yield matched

        # nsmallest retains only the requested number of records in memory.
        def order(row):
            timestamp = publication(row["published"])
            if timestamp is None:
                return (1, 0, row["id"])
            direction = 1 if query.order == "asc" and not query.enrichment else -1
            return (0, direction * timestamp.timestamp(), row["id"])

        size = query.candidate_limit if query.enrichment else query.limit
        results = heapq.nsmallest(size, matches(), key=order)
        response = {"ref": ref, "total": total, "results": results}
        if query.enrichment:
            ranked = prioritize(enrich(results, nvd_key), query)
            response.update(results=ranked[:query.limit], candidates_evaluated=len(results),
                            candidates_truncated=total > len(results), filtered_total=len(ranked))
        return response
    except HTTPError as error:
        error.close()
        raise SourceError(f"GitHub respondeu com HTTP {error.code}.") from None
    except (URLError, OSError, tarfile.TarError, ValueError, KeyError, TypeError, AttributeError):
        raise SourceError("Não foi possível ler os dados oficiais de CVE por completo.") from None
