import numpy as np
import pandas as pd
import pytest

from once_yama.data import HORIZON, parse_cve
from once_yama.strategies import FIXED, features, find_names, kev_names, snapshot, train
from once_yama.study import caught, interval

DAY = pd.Timestamp("2024-06-01")


def world(n=400, seed=0):
    rng = np.random.default_rng(seed)
    names = [f"CVE-2024-{i:04}" for i in range(n)]
    nvd = pd.DataFrame(
        {
            "published": DAY - pd.to_timedelta(rng.integers(1, 900, n), "D"),
            "cvss": rng.uniform(2, 10, n).round(1),
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N",
            "cwe": "CWE-79",
            "vendors": [["acme"] if i % 2 else ["other"] for i in range(n)],
            "text": "A remote attacker can execute arbitrary code.",
            "names": [[] for _ in range(n)],
        },
        index=names,
    )
    return nvd, pd.Series(rng.uniform(0, 1, n), names)


def kev_of(**days):
    rows = [
        (f"CVE-2024-{int(k[1:]):04}", "Acme", "Web Tool", pd.Timestamp(v)) for k, v in days.items()
    ]
    return pd.DataFrame(rows, columns=["cve", "vendor", "product", "added"])


def test_snapshot_knows_only_the_past():
    nvd, scores = world()
    nvd.loc["CVE-2024-0005", "published"] = DAY + pd.Timedelta(days=1)
    kev = kev_of(
        c1="2024-05-01", c2="2024-06-20", c3="2024-06-01", c4="2024-12-01", c5="2024-06-30"
    )
    rows = snapshot(DAY, nvd, kev, scores, scores)
    assert not {"CVE-2024-0001", "CVE-2024-0003", "CVE-2024-0005"} & set(rows.index)
    assert list(rows.index[rows.exploited]) == ["CVE-2024-0002"]  # 4 was later than 90 days
    # Vendor history counts 1 and 3 (both acme), not the later additions.
    assert rows.loc["CVE-2024-0007", "vendor_history"] == 2
    assert rows.loc["CVE-2024-0008", "vendor_history"] == 0


def test_later_events_change_nothing_but_the_outcome():
    nvd, scores = world()
    quiet = kev_of(c1="2024-05-01")
    busy = kev_of(c1="2024-05-01", c2="2024-06-20", c9="2024-07-01")
    a, b = (snapshot(DAY, nvd, kev, scores, scores) for kev in (quiet, busy))
    pd.testing.assert_frame_equal(a.drop(columns="exploited"), b.drop(columns="exploited"))
    pd.testing.assert_frame_equal(features(a), features(b))


def test_the_model_ignores_fields_that_are_filled_in_later():
    nvd, scores = world()
    changed = nvd.assign(cvss=None, vector="", cwe="", vendors=[[]] * len(nvd))
    kev = kev_of(c1="2024-05-01")
    a, b = (features(snapshot(DAY, n, kev, scores, scores)) for n in (nvd, changed))
    pd.testing.assert_frame_equal(a, b)


def test_names_in_the_description():
    names = kev_names(kev_of(c1="2024-05-01", c2="2024-05-02"))
    assert names.to_dict() == {"acme": 2, "web tool": 2}
    text = pd.Series({"a": "The ACME firewall.", "b": "Acmenia.", "c": "", "d": "Web tool."})
    assert find_names(text, set(names.index)).to_dict() == {
        "a": ["acme"], "b": [], "c": [], "d": ["web tool"],
    }  # fmt: skip


def test_names_attacked_later_do_not_count_yet():
    nvd, scores = world()
    nvd["names"] = [["acme"]] * len(nvd)
    rows = snapshot(DAY, nvd, kev_of(c1="2024-05-01", c2="2024-06-20"), scores, scores)
    assert set(rows.text_history) == {1}


def test_model_learns_a_simple_rule():
    nvd, scores = world(3000)
    rows = snapshot(DAY, nvd, kev_of(c1="2024-05-01"), scores, scores)
    rows["exploited"] = (rows.epss > 0.9) & (rows.age < 300)
    score = train([rows])(rows)
    assert score[rows.exploited].min() > score[~rows.exploited].median()


@pytest.mark.parametrize("name", FIXED)
def test_every_strategy_orders_everything(name):
    nvd, scores = world()
    nvd.loc[nvd.index[:5], "cvss"] = None
    rows = snapshot(DAY, nvd, kev_of(c1="2024-05-01"), scores, scores)
    assert FIXED[name](rows).notna().all()


def test_places():
    rows = pd.DataFrame({"exploited": [True, False, True]}, index=["a", "b", "c"])
    result = caught(rows, pd.Series([0.1, 0.5, 0.9], rows.index))
    assert result.place.to_dict() == {"a": 3, "c": 1}


def test_interval_contains_the_share():
    hits = pd.DataFrame({"day": np.repeat(range(10), 20), "hit": [True, False] * 100})
    low, high = interval(hits)
    assert low <= 0.5 <= high


def test_parse():
    cve = {
        "id": "CVE-2024-1", "published": "2024-01-02T03:04:05", "vulnStatus": "Analyzed",
        "metrics": {
            "cvssMetricV2": [{"cvssData": {"baseScore": 5.0, "vectorString": "AV:N"}}],
            "cvssMetricV31": [
                {"type": "Secondary", "cvssData": {"baseScore": 6.0, "vectorString": "x"}},
                {"type": "Primary", "cvssData": {"baseScore": 9.8, "vectorString": "y"}},
            ],
        },
        "descriptions": [{"lang": "es", "value": "no"}, {"lang": "en", "value": "yes"}],
        "weaknesses": [{"description": [{"value": "NVD-CWE-noinfo"}, {"value": "CWE-79"}]}],
        "configurations": [{"nodes": [{"cpeMatch": [
            {"vulnerable": True, "criteria": "cpe:2.3:a:acme:tool:1:*"},
            {"vulnerable": False, "criteria": "cpe:2.3:o:linux:kernel:1:*"},
        ]}]}],
    }  # fmt: skip
    row = parse_cve({"cve": cve})
    assert (row["cvss"], row["cwe"], row["vendors"], row["text"]) == (
        9.8,
        "CWE-79",
        ["acme"],
        "yes",
    )
    assert parse_cve({"cve": cve | {"vulnStatus": "Rejected"}}) is None
    assert parse_cve({"cve": cve | {"metrics": {}, "weaknesses": []}})["cvss"] is None
    assert HORIZON.days == 90
