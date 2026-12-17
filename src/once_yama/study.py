"""Replays every quarter and writes results/report.md and results/results.json."""

import json
from pathlib import Path

import numpy as np
import pandas as pd

from once_yama.data import HORIZON, SNAPSHOTS, load
from once_yama.strategies import FIXED, find_names, kev_names, leaky_features, snapshot, train

EFFORT = (100, 500, 1000, 5000)  # how many CVEs a team can patch per quarter
WARM_UP = 4  # snapshots the model needs before its first forecast
OUT = Path("results")


def caught(rows: pd.DataFrame, score: pd.Series) -> pd.DataFrame:
    """For every CVE that was exploited next: was it within the first N?"""
    place = score.rank(ascending=False, method="first")[rows.exploited]
    return pd.DataFrame({n: place <= n for n in EFFORT} | {"place": place})


def interval(values: pd.DataFrame, draws: int = 5000, seed: int = 0) -> tuple[float, float]:
    """95% interval of the share of hits. Whole quarters are resampled, since CVEs that are added
    together are not independent."""
    per_day = values.groupby("day")["hit"].agg(["sum", "size"]).to_numpy()
    picks = np.random.default_rng(seed).integers(0, len(per_day), (draws, len(per_day)))
    total = per_day[picks].sum(axis=1)
    low, high = np.quantile(total[:, 0] / total[:, 1], [0.025, 0.975])
    return float(low), float(high)


def replay(nvd, kev, epss) -> tuple[pd.DataFrame, pd.DataFrame]:
    """(one row per strategy and exploited CVE, one row per quarter)."""
    found, quarters, past = [], [], []
    for number, day in enumerate(SNAPSHOTS[1:], start=1):
        rows = snapshot(day, nvd, kev, epss[day], epss[SNAPSHOTS[number - 1]])
        later = kev[(kev.added > day) & (kev.added <= day + HORIZON)]
        published = nvd.published.reindex(later.cve)
        quarters.append(
            {
                "day": str(day.date()),
                "open": len(rows),
                "exploited": len(later),
                "could_be_ranked": int(rows.exploited.sum()),
                "published_later": int((published > day).sum()),
                "high_or_critical": int((rows.cvss >= 7).sum()),
            }
        )
        ready = [r for d, r in past if d + HORIZON <= day]
        strategies = dict(FIXED)
        if len(ready) >= WARM_UP:
            strategies["own model"] = train(ready)
            strategies["own model, leaking"] = train(ready, leaky_features)
        for name, strategy in strategies.items():
            result = caught(rows, strategy(rows)).assign(strategy=name, day=day)
            found.append(result.rename_axis("cve").reset_index())
        past.append((day, rows))
        print(day.date(), quarters[-1], flush=True)
    return pd.concat(found), pd.DataFrame(quarters)


def main() -> None:
    nvd, kev, epss = load()
    nvd["names"] = find_names(nvd.text, set(kev_names(kev).index))
    found, quarters = replay(nvd, kev, epss)
    OUT.mkdir(exist_ok=True)
    found.to_csv(OUT / "places.csv", index=False)
    quarters.to_csv(OUT / "quarters.csv", index=False)

    first = found[found.strategy == "own model"].day.min()
    exam = found[found.day >= first]
    q = quarters[pd.to_datetime(quarters.day) >= first]
    numbers: dict = {"first_day": str(first.date()), "last_day": quarters.day.iloc[-1]}
    numbers |= {k: int(q[k].sum()) for k in ("exploited", "could_be_ranked", "published_later")}
    numbers |= {k: int(q[k].median()) for k in ("open", "high_or_critical")}
    text = [
        "# Results",
        "",
        f"{len(q)} quarters from {numbers['first_day']} to {numbers['last_day']}. "
        f"{numbers['exploited']} CVEs were added to CISA's list within 90 days of a snapshot; "
        f"{numbers['published_later']} of them were not yet published on the snapshot day and "
        f"{numbers['could_be_ranked']} could be ranked.",
        "",
        f"On a typical day {numbers['open']:,} CVEs were open, {numbers['high_or_critical']:,} "
        "of them with CVSS 7 or higher.",
        "",
        "Share of the rankable CVEs that were caught by patching the first N (95% interval):",
        "",
        "| strategy | " + " | ".join(f"first {n}" for n in EFFORT) + " | median place |",
        "|---" * (len(EFFORT) + 2) + "|",
    ]
    numbers["strategies"] = {}
    for name, mine in exam.groupby("strategy"):
        cells, entry = [], {"median_place": float(mine.place.median())}
        for n in EFFORT:
            hits = mine[["day"]].assign(hit=mine[n].astype(bool))
            low, high = interval(hits)
            entry[str(n)] = [float(hits.hit.mean()), low, high]
            cells.append(f"{hits.hit.mean():.0%} ({low:.0%}-{high:.0%})")
        numbers["strategies"][name] = entry
        cells.append(f"{entry['median_place']:,.0f}")
        text.append(f"| {name} | " + " | ".join(cells) + " |")
    text += ["", "Caught by the first 1000, per quarter:", ""]
    table = exam.pivot_table(index="day", columns="strategy", values=1000, aggfunc="sum")
    sizes = exam[exam.strategy == "EPSS"].groupby("day").size()
    text += [
        "| quarter | exploited | " + " | ".join(table) + " |",
        "|---" * (len(table.columns) + 2) + "|",
    ]
    for day, row in table.iterrows():
        text.append(
            f"| {day.date()} | {sizes[day]} | " + " | ".join(str(int(v)) for v in row) + " |"
        )
    (OUT / "report.md").write_text("\n".join(text) + "\n")
    (OUT / "results.json").write_text(json.dumps(numbers, indent=1) + "\n")
    print("\n".join(text))


if __name__ == "__main__":
    main()
