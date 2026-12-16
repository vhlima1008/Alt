"""Independent, rate-limited connectors for CVE enrichment."""

from collections import OrderedDict, deque
from datetime import UTC, datetime
import json
from threading import RLock
from time import monotonic
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, build_opener

from .core import NoRedirect

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS = "https://api.first.org/data/v1/epss"
KEV = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"


class SourceFailure(Exception):
    """Safe error with a processing status for the caller."""


def utc_now():
    return datetime.now(UTC).isoformat()


def fetch_json(url, headers=None):
    # Provider credentials must remain on the original host.
    headers = {"User-Agent": "Alt-CVE/0.2", "Accept": "application/json", **(headers or {})}
    try:
        with build_opener(NoRedirect()).open(Request(url, headers=headers), timeout=10) as response:
            return json.load(response)
    except HTTPError as error:
        error.close()
        status = "rate_limited" if error.code == 429 else "unavailable"
        raise SourceFailure(status, f"HTTP {error.code}") from None


class SourceCache:
    """Bounded in-process cache and quota shared by CLI or server requests."""

    def __init__(self, capacity=512):
        self.entries = OrderedDict()
        self.capacity = capacity
        self.windows = {}
        self.lock = RLock()

    def request(self, key, quota, interval, ttl, retrieve):
        # Serialize requests within a source to coalesce concurrent cache misses.
        source = key[0]
        with self.lock:
            window, lock = self.windows.setdefault(source, (deque(), RLock()))
        with lock:
            now = monotonic()
            with self.lock:
                cached = self.entries.get(key)
                if cached and cached[0] > now:
                    self.entries.move_to_end(key)
                    return cached[1]
            while window and now - window[0] >= interval:
                window.popleft()
            if len(window) >= quota:
                raise SourceFailure("rate_limited", "Cota local do provedor atingida.")
            window.append(now)
            value = (retrieve(), utc_now())
            with self.lock:
                self.entries[key] = (monotonic() + ttl, value)
                self.entries.move_to_end(key)
                while len(self.entries) > self.capacity:
                    self.entries.popitem(last=False)
            return value


CACHE = SourceCache()


def nvd_lookup(identifier, api_key=None):
    url = NVD + "?" + urlencode({"cveIds": identifier})
    headers = {"apiKey": api_key} if api_key else {}

    def retrieve():
        items = fetch_json(url, headers)["vulnerabilities"]
        return next((item["cve"] for item in items if item["cve"]["id"] == identifier), None)

    return CACHE.request(("nvd", identifier), 50 if api_key else 5, 30, 3600, retrieve)


def epss_batch(identifiers):
    ids = ",".join(sorted(identifiers))
    url = EPSS + "?" + urlencode({"cve": ids, "limit": len(identifiers)})

    def retrieve():
        return {item["cve"]: item for item in fetch_json(url)["data"]}

    return CACHE.request(("epss", ids), 5, 60, 3600, retrieve)


def kev_catalog():
    def retrieve():
        data = fetch_json(KEV)
        rows = {item["cveID"]: item for item in data["vulnerabilities"]}
        if data["count"] != len(rows) or not data["dateReleased"]:
            raise ValueError("Incomplete KEV catalog")
        return data["dateReleased"], rows

    return CACHE.request(("kev",), 2, 60, 3600, retrieve)
