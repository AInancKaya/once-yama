"""Downloads three public sources into ``data/`` and reduces them to small tables.

- CISA KEV: vulnerabilities known to be exploited, with the day they were added
- FIRST EPSS: the daily exploitation forecast, as it was published on each snapshot day
- NVD: publication day, CVSS score, weakness type and vendors of every CVE (today's version)
"""

import gzip
import json
import ssl
import time
import urllib.error
import urllib.request
from pathlib import Path

import pandas as pd
import truststore

FOLDER = Path("data")
HORIZON = pd.Timedelta(days=90)
FIRST, LAST = "2022-03-01", "2026-09-01"  # EPSS version 2 started in February 2022
SNAPSHOTS = list(pd.date_range(FIRST, LAST, freq="QS-MAR"))
NVD_YEARS = range(2002, 2027)
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-{day}.csv.gz"
NVD_URL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.json.gz"
TLS = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
CVSS = ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2")  # first one present wins


def _get(url: str) -> bytes:
    for attempt in range(4):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "once-yama"})
            with urllib.request.urlopen(request, timeout=120, context=TLS) as reply:
                return reply.read()
        except OSError as error:
            if attempt == 3 or getattr(error, "code", 0) in (403, 404):
                raise
            time.sleep(5 * 2**attempt)
    raise AssertionError


def _epss(day: pd.Timestamp) -> bytes:
    """A few days are missing from the archive (it answers 403); then the day before is used."""
    for back in range(8):
        try:
            return _get(EPSS_URL.format(day=(day - pd.Timedelta(days=back)).date()))
        except urllib.error.HTTPError as error:
            if error.code not in (403, 404):
                raise
    raise FileNotFoundError(f"No EPSS scores in the week before {day.date()}")


def parse_cve(item: dict) -> dict | None:
    """One row per CVE, or None if it was rejected."""
    cve = item["cve"]
    if cve.get("vulnStatus") == "Rejected":
        return None
    metrics = cve.get("metrics", {})
    entries = next((metrics[name] for name in CVSS if metrics.get(name)), [])
    best = max(entries, key=lambda e: e.get("type") == "Primary", default={}).get("cvssData", {})
    vendors = {
        match["criteria"].split(":")[3]
        for config in cve.get("configurations", [])
        for node in config.get("nodes", [])
        for match in node.get("cpeMatch", [])
        if match.get("vulnerable")
    }
    weaknesses = [d["value"] for w in cve.get("weaknesses", []) for d in w["description"]]
    return {
        "cve": cve["id"],
        "published": cve["published"][:10],
        "cvss": best.get("baseScore"),
        "vector": best.get("vectorString", ""),
        "cwe": next((w for w in weaknesses if w.startswith("CWE-")), ""),
        "vendors": sorted(vendors)[:20],
        "text": next((d["value"] for d in cve["descriptions"] if d["lang"] == "en"), "")[:1000],
    }


def download() -> None:
    FOLDER.mkdir(exist_ok=True)
    kev = json.loads(_get(KEV_URL))["vulnerabilities"]
    table = pd.DataFrame(kev)[["cveID", "vendorProject", "product", "dateAdded"]]
    table.columns = ["cve", "vendor", "product", "added"]
    table.to_csv(FOLDER / "kev.csv", index=False)
    for day in SNAPSHOTS:
        target = FOLDER / f"epss-{day.date()}.parquet"
        if not target.exists():
            raw = gzip.decompress(_epss(day))
            (FOLDER / "tmp.csv").write_bytes(raw)
            scores = pd.read_csv(FOLDER / "tmp.csv", comment="#", usecols=["cve", "epss"])
            scores.to_parquet(target, index=False)
            print(target.name, len(scores), flush=True)
    for year in NVD_YEARS:
        target = FOLDER / f"nvd-{year}.parquet"
        if not target.exists():
            items = json.loads(gzip.decompress(_get(NVD_URL.format(year=year))))["vulnerabilities"]
            rows = [row for item in items if (row := parse_cve(item))]
            pd.DataFrame(rows).to_parquet(target, index=False)
            print(target.name, len(rows), flush=True)
            time.sleep(2)
    (FOLDER / "tmp.csv").unlink(missing_ok=True)


def load() -> tuple[pd.DataFrame, pd.DataFrame, dict[pd.Timestamp, pd.Series]]:
    """(one row per CVE, KEV, EPSS scores per snapshot day)."""
    nvd = pd.concat([pd.read_parquet(p) for p in sorted(FOLDER.glob("nvd-*.parquet"))])
    nvd["published"] = pd.to_datetime(nvd["published"])
    kev = pd.read_csv(FOLDER / "kev.csv", parse_dates=["added"])
    epss = {
        day: pd.read_parquet(FOLDER / f"epss-{day.date()}.parquet").set_index("cve")["epss"]
        for day in SNAPSHOTS
    }
    return nvd.drop_duplicates("cve").set_index("cve"), kev, epss


if __name__ == "__main__":
    download()
