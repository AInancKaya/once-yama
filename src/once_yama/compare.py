"""Is the model really better than the simple orderings? Reads results/places.csv."""

import numpy as np
import pandas as pd

from once_yama.study import EFFORT, OUT


def lead(places: pd.DataFrame, a: str, b: str, n: int, draws: int = 5000, seed: int = 0):
    """Share caught by ``a`` minus share caught by ``b``, with a 95% interval over quarters."""
    hits = places.pivot(index=["day", "cve"], columns="strategy", values=str(n)).astype(float)
    gap = (hits[a] - hits[b]).groupby("day").agg(["sum", "size"]).to_numpy()
    picks = np.random.default_rng(seed).integers(0, len(gap), (draws, len(gap)))
    total = gap[picks].sum(axis=1)
    low, high = np.quantile(total[:, 0] / total[:, 1], [0.025, 0.975])
    return gap[:, 0].sum() / gap[:, 1].sum(), low, high


def main() -> None:
    places = pd.read_csv(OUT / "places.csv")
    places = places[places.day >= places[places.strategy == "own model"].day.min()]
    lines = ["# Lead of the own model, in percentage points (95% interval)", ""]
    lines += ["| against | " + " | ".join(f"first {n}" for n in EFFORT) + " |"]
    lines += ["|---" * (len(EFFORT) + 1) + "|"]
    for other in ("EPSS", "EPSS, last year first"):
        cells = (lead(places, "own model", other, n) for n in EFFORT)
        text = " | ".join(f"{100 * m:+.0f} ({100 * a:+.0f} to {100 * b:+.0f})" for m, a, b in cells)
        lines.append(f"| {other} | {text} |")
    (OUT / "lead.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
