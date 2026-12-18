"""Turn the sources into rows: one vulnerability, as it was known on one day.

Rule for this file: a row for day T may only use facts that were public on day T.
"""

import re
from datetime import date, timedelta
from pathlib import Path

import numpy as np
import pandas as pd

HORIZON_DAYS = 30

# Words in the publisher's description that say what an attacker gains or needs.
PHRASES = {
    "says_code_execution": r"code execution|execute arbitrary (?:code|commands)|execute code",
    "says_command_injection": r"command injection|os command",
    "says_auth_bypass": r"authentication bypass|bypass authentication|improper authentication"
    r"|missing authentication",
    "says_unauthenticated": r"unauthenticated",
    "says_privilege": r"elevation of privilege|privilege escalation|escalate privileges"
    r"|elevate privileges",
    "says_deserialization": r"deseriali[sz]ation",
    "says_traversal": r"path traversal|directory traversal",
    "says_upload": r"file upload|upload arbitrary",
    "says_memory": r"use.after.free|type confusion|out.of.bounds write|buffer overflow",
    "says_sql_injection": r"sql injection",
    "says_xss": r"cross.site scripting|\bxss\b",
    "says_plugin": r"plugin|wordpress",
}

CVSS = {
    "network": ("AV", {"N"}),
    "no_privileges": ("PR", {"N"}),
    "no_interaction": ("UI", {"N"}),
    "low_complexity": ("AC", {"L"}),
}
IMPACTS = {"impact_c": ("C", "VC"), "impact_i": ("I", "VI"), "impact_a": ("A", "VA")}

NUMERIC = [
    "epss",
    "percentile",
    "epss_change",
    "age_days",
    "publisher_kev_year",
    "publisher_kev_rate",
    "vendor_kev_year",
    "vendor_kev_total",
]
STATIC = ["has_vector", *CVSS, *IMPACTS, *PHRASES]
FEATURES = [*NUMERIC, *STATIC]


def describe(nvd: pd.DataFrame, kev: pd.DataFrame) -> pd.DataFrame:
    """Facts that do not depend on the day. Run once for all vulnerabilities."""
    out = nvd[["cve", "published", "publisher"]].copy()
    text = nvd.text.str.lower()
    for name, pattern in PHRASES.items():
        out[name] = text.str.contains(pattern, regex=True).astype("int8")

    parts = [dict(p.split(":", 1) for p in v.split("/") if ":" in p) for v in nvd.vector]
    out["has_vector"] = (nvd.vector != "").astype("int8").to_numpy()
    for name, (key, good) in CVSS.items():
        out[name] = np.array([p.get(key) in good for p in parts], dtype="int8")
    for name, keys in IMPACTS.items():
        out[name] = np.array([any(p.get(k) == "H" for k in keys) for p in parts], dtype="int8")

    # Vendor names seen in KEV, searched in the description. Only the *counts* are used as
    # features, and they are taken as of each day, so a later vendor counts as zero before.
    names = sorted(set(kev.vendor), key=len, reverse=True)
    pattern = re.compile(r"\b(" + "|".join(map(re.escape, names)) + r")\b")
    out["vendors"] = [tuple(set(pattern.findall(t))) for t in text]
    return out


def load(root: Path) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Return (kev, described vulnerabilities)."""
    kev = pd.read_parquet(root / "kev.parquet")
    nvd = pd.concat(
        [pd.read_parquet(p) for p in sorted((root / "nvd").glob("*.parquet"))], ignore_index=True
    ).drop_duplicates("cve", keep="last")
    return kev, describe(nvd, kev)


def read_epss(root: Path, day: date) -> pd.DataFrame:
    return pd.read_parquet(root / "epss" / f"{day}.parquet")


def snapshot(
    day: date, kev: pd.DataFrame, cves: pd.DataFrame, now: pd.DataFrame, before: pd.DataFrame
) -> pd.DataFrame:
    """Every published vulnerability not yet known to be exploited, as seen on `day`.

    `now` is EPSS on `day`; `before` is an older EPSS file, for the recent change.
    """
    today = pd.Timestamp(day)
    known = kev[kev.added <= today]
    recent = known[known.added > today - pd.Timedelta(days=365)]

    rows = cves[(cves.published < today) & ~cves.cve.isin(known.cve)]
    rows = rows.merge(now[["cve", "epss", "percentile"]], on="cve")
    earlier = rows.cve.map(before.set_index("cve").epss)
    rows["epss_change"] = (rows.epss - earlier).fillna(0.0)
    rows["age_days"] = (today - rows.published).dt.days

    published = cves[cves.published < today]
    publisher_of = published.set_index("cve").publisher
    last_year = published[published.published > today - pd.Timedelta(days=365)]
    hits = recent.cve.map(publisher_of).value_counts()
    volume = last_year.publisher.value_counts()
    rows["publisher_kev_year"] = rows.publisher.map(hits).fillna(0)
    # +50 keeps a publisher with one CVE and one hit from looking like a certainty.
    rows["publisher_kev_rate"] = rows.publisher_kev_year / (
        rows.publisher.map(volume).fillna(0) + 50
    )

    year, total = recent.vendor.value_counts().to_dict(), known.vendor.value_counts().to_dict()
    rows["vendor_kev_year"] = [max((year.get(v, 0) for v in vs), default=0) for vs in rows.vendors]
    rows["vendor_kev_total"] = [
        max((total.get(v, 0) for v in vs), default=0) for vs in rows.vendors
    ]
    rows["day"] = today
    return rows.drop(columns=["vendors"]).reset_index(drop=True)


def label(rows: pd.DataFrame, kev: pd.DataFrame) -> pd.Series:
    """1 if the vulnerability entered KEV within the horizon after the row's day."""
    added = rows.cve.map(kev.set_index("cve").added)
    return ((added > rows.day) & (added <= rows.day + timedelta(days=HORIZON_DAYS))).astype("int8")
