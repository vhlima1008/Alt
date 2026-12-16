"""Stream CVE records directly from the official CVE Program repository."""

from dataclasses import dataclass
from datetime import UTC, datetime
import heapq
import json
import re
import tarfile
import sys
from urllib.error import HTTPError, URLError
from urllib.request import urlopen

from .core import InputError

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


def search(query):
    if query.id and not ID.fullmatch(query.id):
        raise InputError("ID de CVE inválido.")
    if query.release and query.release != "latest" and not TAG.fullmatch(query.release):
        raise InputError("Informe uma tag de release do cvelistV5.")
    if query.schema and not SCHEMA.fullmatch(query.schema):
        raise InputError("Versão de esquema inválida.")
    if not 1 <= query.limit <= 1000:
        raise InputError("O limite deve estar entre 1 e 1000.")
    if query.start is not None and query.end is not None and query.start >= query.end:
        raise InputError("Período inválido ou conflitante.")
    try:
        release = query.release
        if release == "latest":
            with urlopen(f"https://api.github.com/repos/{REPO}/releases/latest", timeout=20) as response:
                release = json.load(response)["tag_name"]
            if not isinstance(release, str) or not TAG.fullmatch(release):
                raise SourceError("O GitHub retornou uma tag de release inesperada.")
        ref = f"refs/tags/{release}" if release else "refs/heads/main"
        total = 0

        def matches():
            nonlocal total
            for path, record in records(ref, query.id):
                matched = entry(record, query, ref, path)
                if matched is not None:
                    total += 1
                    yield matched

        # nsmallest retains only the requested number of records in memory.
        def order(row):
            timestamp = publication(row["published"])
            return (-(timestamp.timestamp() if timestamp else 0), row["id"])

        results = heapq.nsmallest(query.limit, matches(), key=order)
        return {"ref": ref, "total": total, "results": results}
    except HTTPError as error:
        error.close()
        raise SourceError(f"GitHub respondeu com HTTP {error.code}.") from None
    except (URLError, OSError, tarfile.TarError, ValueError, KeyError, TypeError):
        raise SourceError("Não foi possível ler os dados oficiais de CVE por completo.") from None
