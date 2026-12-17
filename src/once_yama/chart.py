"""Draws ``docs/first-1000.svg`` from ``results/results.json``."""

import json
from pathlib import Path

ORDERS = {
    "CVSS": "CVSS severity",
    "newest first": "Newest first",
    "EPSS": "EPSS",
    "EPSS, last year first": "EPSS, last year's CVEs first",
    "own model": "Own model",
}
LEFT, SCALE, ROW = 250, 1500, 46  # pixels; SCALE is pixels per 100%


def draw(strategies: dict) -> str:
    height = 110 + ROW * len(ORDERS)
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 {height}" role="img"'
        ' font-family="system-ui, sans-serif" font-size="15">',
        "<title>Share of exploited CVEs caught by patching the first 1,000, by order</title>",
        f'<rect width="760" height="{height}" rx="8" fill="#fcfcfb"/>',
        '<text x="24" y="36" font-size="18" font-weight="600" fill="#0b0b0b">'
        "Exploited CVEs caught by the first 1,000 patches</text>",
    ]
    for i, (key, label) in enumerate(ORDERS.items()):
        share, low, high = strategies[key]["1000"][0], *strategies[key]["1000"][1:]
        y, colour = 64 + i * ROW, "#2a78d6" if key == "own model" else "#a3a29d"
        middle = y + 12
        out += [
            f'<text x="{LEFT - 12}" y="{y + 17}" text-anchor="end" fill="#0b0b0b">{label}</text>',
            f'<rect x="{LEFT}" y="{y}" width="{share * SCALE:.1f}" height="24" rx="4"'
            f' fill="{colour}"/>',
            f'<path d="M{LEFT + low * SCALE:.1f} {middle}H{LEFT + high * SCALE:.1f}"'
            ' stroke="#0b0b0b" stroke-width="1.5"/>',
            f'<text x="{LEFT + high * SCALE + 12:.1f}" y="{y + 17}" font-weight="600"'
            f' fill="#0b0b0b">{100 * share:.0f}%</text>',
        ]
    out.append(
        f'<text x="24" y="{height - 20}" font-size="13" fill="#52514e">14 quarters, 2023-2026. '
        "The thin line is the 95% interval.</text></svg>"
    )
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    results = json.loads(Path("results/results.json").read_text())
    Path("docs").mkdir(exist_ok=True)
    Path("docs/first-1000.svg").write_text(draw(results["strategies"]))
