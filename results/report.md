# Results

14 quarters from 2023-06-01 to 2026-09-01. 868 CVEs were added to CISA's list within 90 days of a snapshot; 503 of them were not yet published on the snapshot day and 362 could be ranked.

On a typical day 261,478 CVEs were open, 133,404 of them with CVSS 7 or higher.

Share of the rankable CVEs that were caught by patching the first N (95% interval):

| strategy | first 100 | first 500 | first 1000 | first 5000 | median place |
|---|---|---|---|---|---|
| CVSS | 2% (0%-4%) | 3% (1%-6%) | 3% (1%-6%) | 4% (1%-6%) | 53,452 |
| CVSS x EPSS | 1% (0%-3%) | 6% (4%-9%) | 9% (6%-12%) | 20% (14%-27%) | 65,301 |
| EPSS | 4% (2%-6%) | 8% (5%-12%) | 11% (7%-14%) | 19% (14%-25%) | 70,174 |
| EPSS, last year first | 4% (3%-7%) | 10% (7%-14%) | 14% (10%-19%) | 23% (19%-28%) | 35,746 |
| newest first | 0% (0%-1%) | 4% (2%-6%) | 7% (5%-10%) | 17% (14%-19%) | 39,276 |
| own model | 5% (3%-7%) | 14% (11%-18%) | 20% (15%-25%) | 41% (36%-47%) | 8,014 |
| own model, leaking | 7% (4%-10%) | 18% (14%-21%) | 28% (22%-33%) | 51% (46%-55%) | 4,876 |

Caught by the first 1000, per quarter:

| quarter | exploited | CVSS | CVSS x EPSS | EPSS | EPSS, last year first | newest first | own model | own model, leaking |
|---|---|---|---|---|---|---|---|---|
| 2023-06-01 | 22 | 0 | 3 | 3 | 2 | 3 | 3 | 3 |
| 2023-09-01 | 16 | 0 | 4 | 4 | 5 | 4 | 4 | 7 |
| 2023-12-01 | 19 | 0 | 1 | 0 | 8 | 2 | 4 | 3 |
| 2024-03-01 | 13 | 0 | 3 | 3 | 2 | 0 | 2 | 4 |
| 2024-06-01 | 16 | 1 | 1 | 1 | 1 | 2 | 4 | 4 |
| 2024-09-01 | 32 | 0 | 2 | 4 | 1 | 3 | 4 | 10 |
| 2024-12-01 | 29 | 0 | 1 | 1 | 3 | 3 | 5 | 7 |
| 2025-03-01 | 27 | 0 | 0 | 0 | 2 | 0 | 7 | 8 |
| 2025-06-01 | 29 | 1 | 3 | 6 | 7 | 2 | 10 | 8 |
| 2025-09-01 | 31 | 1 | 5 | 6 | 2 | 2 | 1 | 3 |
| 2025-12-01 | 23 | 0 | 1 | 2 | 4 | 1 | 4 | 5 |
| 2026-03-01 | 46 | 2 | 3 | 5 | 7 | 4 | 14 | 18 |
| 2026-06-01 | 24 | 4 | 2 | 1 | 2 | 1 | 6 | 9 |
| 2026-09-01 | 35 | 3 | 3 | 3 | 5 | 0 | 5 | 12 |
