"""Ways to order the open vulnerabilities. A higher score means: patch earlier.

Every strategy gets a table of the CVEs that were public and not known to be exploited on the
snapshot day. Nothing in that table comes from later days, except the limits named in the README.
"""

import re
from collections.abc import Callable

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier

from once_yama.data import HORIZON

Strategy = Callable[[pd.DataFrame], pd.Series]
YEAR = 365

WORDS = {
    "remote": "remote", "unauthenticated": "unauthenticated|without authentication",
    "execute": "execute arbitrary|code execution|command injection", "sql": "sql injection",
    "memory": "use.after.free|out.of.bounds|buffer overflow|type confusion",
    "script": "cross.site scripting", "upload": "file upload|unrestricted upload",
    "traversal": "traversal", "bypass": "bypass", "privilege": "privilege",
    "denial": "denial of service", "plugin": "wordpress|plugin",
}  # fmt: skip


GENERIC = {"multiple products", "server", "multiple", "products", "various", "project"}


def kev_names(kev: pd.DataFrame) -> pd.Series:
    """How many entries of the list carry each vendor or product name."""
    names = pd.concat([kev.vendor, kev["product"]]).str.lower().str.strip()
    return names[(names.str.len() > 2) & ~names.isin(GENERIC)].value_counts()


def find_names(text: pd.Series, names: set[str]) -> pd.Series:
    """The names that occur in each text as whole words."""
    longest = max((len(n.split()) for n in names), default=0)

    def search(one: str) -> list[str]:
        words = re.findall(r"[\w.+#-]*\w", one.lower())
        phrases = {
            " ".join(words[i : i + n]) for n in range(1, longest + 1) for i in range(len(words))
        }
        return sorted(phrases & names)

    return text.map(search)


def snapshot(
    day: pd.Timestamp, nvd: pd.DataFrame, kev: pd.DataFrame, epss: pd.Series, before: pd.Series
) -> pd.DataFrame:
    """The open CVEs of one day, what was known about them, and whether they were exploited next.

    ``before`` holds the EPSS scores of the previous snapshot.
    """
    known = kev[kev.added <= day]
    later = kev[(kev.added > day) & (kev.added <= day + HORIZON)]
    rows = nvd[(nvd.published <= day) & ~nvd.index.isin(known.cve)]
    rows = rows[rows.index.isin(epss.index)].copy()
    rows["epss"] = epss.reindex(rows.index)
    rows["epss_before"] = before.reindex(rows.index)
    rows["age"] = (day - rows.published).dt.days
    # ``names`` was searched with the whole list, but names unknown on that day count as zero.
    counts = rows.names.explode().map(kev_names(known)).fillna(0)
    rows["text_history"] = counts.groupby(level=0).max().reindex(rows.index)
    # Leaks, see ``leaky_features``: NVD fills in the vendors of attacked CVEs first.
    per_vendor = nvd.vendors.reindex(known.cve.unique()).dropna().explode().value_counts()
    counts = rows.vendors.explode().map(per_vendor).fillna(0)
    rows["vendor_history"] = counts.groupby(level=0).max().reindex(rows.index)
    rows["exploited"] = rows.index.isin(later.cve)
    return rows


def cvss(rows: pd.DataFrame) -> pd.Series:
    """Highest severity first; newer first among equals."""
    return rows.cvss.fillna(0) - rows.age / 1e6


def epss(rows: pd.DataFrame) -> pd.Series:
    return rows.epss


def newest(rows: pd.DataFrame) -> pd.Series:
    return -rows.age.astype(float)


def cvss_times_epss(rows: pd.DataFrame) -> pd.Series:
    return rows.cvss.fillna(5) * rows.epss


def recent_epss(rows: pd.DataFrame) -> pd.Series:
    """EPSS, but everything from the last year comes before everything older."""
    return rows.epss + (rows.age <= YEAR)


def features(rows: pd.DataFrame) -> pd.DataFrame:
    """Only facts that existed on the snapshot day: EPSS, age, the CISA list, the description."""
    odds = np.log(rows.epss.clip(1e-5, 0.99999) / (1 - rows.epss.clip(1e-5, 0.99999)))
    table = pd.DataFrame(
        {
            "epss": odds,
            "rise": rows.epss - rows.epss_before,
            "age": np.log1p(rows.age),
            "text_history": rows.text_history,
        }
    )
    text = rows.text.str.lower()
    for name, pattern in WORDS.items():
        table[f"word_{name}"] = text.str.contains(pattern)
    return table.astype(float)


def leaky_features(rows: pd.DataFrame) -> pd.DataFrame:
    """A WARNING, not a method: adds fields that NVD completes after an attack becomes known."""
    return features(rows).assign(
        cvss=rows.cvss.astype(float),
        vendor_history=rows.vendor_history,
        vendors=rows.vendors.str.len(),
        network=rows.vector.str.contains("AV:N").astype(float),
        no_login=rows.vector.str.contains("PR:N|Au:N").astype(float),
    )


def train(past: list[pd.DataFrame], describe=features, seed: int = 0) -> Strategy:
    """A model that learns from earlier snapshots whose 90 days were already over."""
    rng, parts = np.random.default_rng(seed), []
    for rows in past:
        # Almost all CVEs are never exploited; a sample of those is enough.
        negatives = np.flatnonzero(~rows.exploited)
        picked = rng.choice(negatives, min(20_000, len(negatives)), replace=False)
        parts.append(rows.iloc[np.sort(np.r_[picked, np.flatnonzero(rows.exploited)])])
    sample = pd.concat(parts)
    model = HistGradientBoostingClassifier(
        max_depth=4, learning_rate=0.05, max_iter=200, min_samples_leaf=50,
        l2_regularization=1.0, random_state=seed,
    ).fit(describe(sample), sample.exploited)  # fmt: skip
    return lambda rows: pd.Series(model.predict_proba(describe(rows))[:, 1], rows.index)


FIXED: dict[str, Strategy] = {
    "newest first": newest,
    "CVSS": cvss,
    "EPSS": epss,
    "CVSS x EPSS": cvss_times_epss,
    "EPSS, last year first": recent_epss,
}
