# once-yama ("patch first")

[![CI](https://github.com/AInancKaya/once-yama/actions/workflows/ci.yml/badge.svg)](https://github.com/AInancKaya/once-yama/actions/workflows/ci.yml)

**A team can patch 1,000 vulnerabilities per quarter. Which ones?**

On a typical day in this study 261,000 published vulnerabilities (CVEs) are open and half of them are rated
"high" or "critical". Only 34 to 123 a quarter were added to CISA's list of vulnerabilities known to be
exploited. This project goes back to 14 quarter days between June 2023 and September 2026, orders all open CVEs
with what was known *then*, and checks which ones were added to that list in the next 90 days.

## Result

![CVSS order catches 3% of the exploited CVEs, EPSS 11%, the own model 20%](docs/first-1000.svg)

Share of the exploited CVEs that would have been patched in time (95% interval):

| Order | First 100 | First 1,000 | First 5,000 |
|---|---|---|---|
| CVSS severity, highest first | 2% | **3%** (1-6%) | 4% |
| Newest first | 0% | 7% (5-10%) | 17% |
| EPSS, the public exploit forecast | 4% | 11% (7-14%) | 19% |
| EPSS, last year's CVEs first | 4% | 14% (10-19%) | 23% |
| **Own model** | 5% | **20%** (15-25%) | **41%** |

1. **Sorting by severity barely helps.** Severity says how bad an attack would be, not whether it will happen.
2. **Simple advice that works better:** use EPSS and put the CVEs of the last year first.
3. **A small model does better still:** 9 points ahead of EPSS for the first 1,000 (interval 2 to 15). It adds
   the age of the CVE, the rise of its EPSS score, and how often the named product was attacked before. For the
   first 100 there is no clear difference.
4. **No order is enough.** 503 of the 868 CVEs were not even published on the snapshot day. A quarterly patch
   round cannot catch those; fast reaction to new entries on CISA's list matters more.

Details: [results/report.md](results/report.md), [results/lead.md](results/lead.md).

## The mistake I almost published

My first model caught 28% with the first 1,000. That looked too good. The reason was a **leak**: I used today's
vulnerability database (NVD), and NVD completes the entries of attacked CVEs first. Of the 2026 CVEs, 98% of the
attacked ones have the vendor field filled in, but only 40% of the others. The model had learned to spot entries
that were completed *after* the attack.

The published model uses only EPSS as it was on that day, the age, CISA's list as it was on that day, and the
description. A test checks that the fields NVD fills in later have no influence. The leaking version is kept in
the report as a warning.

## Limits

- "Exploited" means "added to CISA's list". The list is incomplete and leans towards products used by US
  agencies. EPSS predicts exploitation attempts anywhere, so this comparison is **not a fair test of EPSS**; it
  asks how well each order anticipates the list. My model is trained on exactly that list.
- CVEs already on the list are left out. They should be patched anyway.
- Descriptions and CVSS scores are today's versions. Descriptions can be edited after an attack, so a small leak
  may remain. For CVSS this would most likely flatter the severity order.
- A real team has only some of these products. It should first filter by what it runs.
- 362 CVEs in 14 quarters are few, and the results differ a lot from quarter to quarter.

## Run it

```bash
uv sync
uv run python -m once_yama.data       # about 100 MB of tables from CISA, FIRST and NVD
uv run python -m once_yama.study      # about 4 minutes
uv run python -m once_yama.compare
uv run python -m once_yama.chart
uv run pytest
```

## Türkçe özet

Bir ekip üç ayda 1.000 güvenlik açığı yamalayabiliyorsa hangilerinden başlamalı? Geçmişteki 14 tarihe dönüp o
gün bilinenlerle sıralama yaptım ve sonraki 90 günde gerçekten saldırılan açıklara baktım. Önem puanına (CVSS)
göre sıralamak bunların yalnızca %3'ünü yakalıyor, EPSS %11'ini, kendi modelim %20'sini. İlk denemede %28
çıkmıştı; nedeni, veritabanının saldırıdan sonra doldurulan alanlarıydı. O sızıntıyı buldum ve giderdim.

## Credits

Built with help from Claude (Anthropic) for code and text. Data: CISA Known Exploited Vulnerabilities catalog,
EPSS by FIRST.org, and the NVD. This product uses NVD data but is not endorsed or certified by the
NVD. MIT License.
