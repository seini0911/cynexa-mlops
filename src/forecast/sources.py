"""Download the three public sources and keep them as small local files.

Everything is stored so that the past can be rebuilt: EPSS is one file per day, and KEV entries
carry the day they were added.
"""

import gzip
import io
import json
import re
from datetime import date, timedelta
from pathlib import Path

import httpx
import pandas as pd

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-{day}.csv.gz"
NVD_URL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.json.gz"
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")
FIRST_YEAR = 2018


def fetch(url: str) -> bytes:
    with httpx.Client(
        transport=httpx.HTTPTransport(retries=3), timeout=180, follow_redirects=True
    ) as c:
        response = c.get(url)
        response.raise_for_status()
        return response.content


def fetch_epss(day: date) -> bytes:
    """A few days are missing from the archive (it answers 403). Use the last day before."""
    for back in range(4):
        try:
            return fetch(EPSS_URL.format(day=day - timedelta(days=back)))
        except httpx.HTTPStatusError as error:
            if error.response.status_code not in (403, 404) or back == 3:
                raise
    raise AssertionError("unreachable")


def write(frame: pd.DataFrame, path: Path) -> None:
    """Write beside the target, then rename: a crash never leaves half a file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_suffix(".partial")
    frame.to_parquet(partial, index=False)
    partial.replace(path)


def parse_kev(raw: bytes) -> pd.DataFrame:
    rows = json.loads(raw)["vulnerabilities"]
    frame = pd.DataFrame(
        {
            "cve": [r["cveID"] for r in rows],
            "added": pd.to_datetime([r["dateAdded"] for r in rows]),
            "vendor": [r["vendorProject"].strip().lower() for r in rows],
        }
    )
    if len(frame) < 1000 or frame.cve.duplicated().any():
        raise ValueError("KEV catalogue looks wrong: too short or has duplicates")
    return frame


def parse_epss(raw: bytes) -> pd.DataFrame:
    text = gzip.decompress(raw).decode()
    # First line since 2022: "#model_version:v2025.03.14,score_date:2025-06-01T00:00:00+0000"
    version = re.match(r"#model_version:([^,]+)", text)
    frame = pd.read_csv(io.StringIO(text), comment="#")
    frame["version"] = version.group(1) if version else "unknown"
    if len(frame) < 50_000 or not frame.epss.between(0, 1).all():
        raise ValueError("EPSS file looks wrong: too short or not probabilities")
    return frame[["cve", "epss", "percentile", "version"]]


def parse_nvd(raw: bytes) -> pd.DataFrame:
    rows = []
    for item in json.loads(gzip.decompress(raw))["vulnerabilities"]:
        cve = item["cve"]
        if cve.get("vulnStatus") == "Rejected" or not CVE_ID.match(cve["id"]):
            continue
        # Only what the organisation that published the CVE said itself. NVD and CISA add their
        # own analysis later, and to exploited vulnerabilities first, so it leaks the answer.
        # The same goes for product lists, reference tags and NVD's own cisaExploitAdd field.
        publisher = cve.get("sourceIdentifier", "")
        vector = ""
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
            own = [m for m in cve.get("metrics", {}).get(key, []) if m["source"] == publisher]
            if own:
                vector = own[0]["cvssData"]["vectorString"]
                break
        weakness = next(
            (
                d["value"]
                for w in cve.get("weaknesses", [])
                if w["source"] == publisher
                for d in w["description"]
                if d["value"].startswith("CWE-")
            ),
            "",
        )
        text = next((d["value"] for d in cve["descriptions"] if d["lang"] == "en"), "")
        rows.append((cve["id"], cve["published"], publisher, vector, weakness, text[:1500]))
    frame = pd.DataFrame(
        rows, columns=["cve", "published", "publisher", "vector", "weakness", "text"]
    )
    frame["published"] = pd.to_datetime(frame.published, format="ISO8601").dt.normalize()
    return frame


def sync(root: Path, days: list[date], refresh: bool = True) -> None:
    """Bring `root` up to date. EPSS days never change, so each is downloaded once."""
    kev = root / "kev.parquet"
    if refresh or not kev.exists():
        write(parse_kev(fetch(KEV_URL)), kev)
    for day in days:
        path = root / "epss" / f"{day}.parquet"
        if not path.exists():
            write(parse_epss(fetch_epss(day)), path)
            print(f"epss {day}", flush=True)
    this_year = date.today().year
    for year in range(FIRST_YEAR, this_year + 1):
        path = root / "nvd" / f"{year}.parquet"
        # Old years barely change; the last two are refreshed every time.
        if not path.exists() or (refresh and year >= this_year - 1):
            write(parse_nvd(fetch(NVD_URL.format(year=year))), path)
            print(f"nvd {year}", flush=True)
